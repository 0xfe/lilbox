//! Resolve Linux private directory views before inspection or mount planning.

use crate::{
    config::PrivateDirectory,
    policy::{ContextPaths, Policy, expand_path, lexical_path, path_aliases, rule},
    rules::{Access, Effect, Rule},
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

/// The tmpfs is writable. Only children in this map refer to the host.
#[derive(Debug)]
pub(crate) struct View {
    /// Root spelling, canonical mount point and declaring profile.
    pub root: Rule,
    /// Canonical mount points and their maximum host access.
    pub entries: BTreeMap<PathBuf, Access>,
}

impl View {
    /// Find the selected host entry covering this canonical sandbox path.
    pub fn entry(&self, path: &Path) -> Option<(&PathBuf, &Access)> {
        self.entries.iter().find(|(root, _)| path.starts_with(root))
    }
}

impl Policy {
    /// Scratch and application tmpfs mounts shadow grants on their host ancestors.
    #[cfg(target_os = "linux")]
    pub(crate) fn tmpfs_roots(&self) -> impl Iterator<Item = &Path> {
        self.temporary_tmpfs.iter().map(PathBuf::as_path).chain(
            self.private_directories
                .iter()
                .map(|v| v.root.resolved.as_path()),
        )
    }

    /// Find the view containing a resolved path.
    pub(crate) fn view(&self, path: &Path) -> Option<&View> {
        self.private_directories
            .iter()
            .find(|v| path.starts_with(&v.root.resolved))
    }

    /// Hidden host links and inaccessible children do not exist in the tmpfs.
    /// Inspect their sandbox spelling without resolving them against the host.
    pub(crate) fn inspection_aliases(&self, path: &Path) -> Result<BTreeSet<PathBuf>> {
        let written = lexical_path(path)?;
        for view in &self.private_directories {
            for root in view.root.paths() {
                if let Ok(suffix) = written.strip_prefix(root) {
                    let in_view = view.root.resolved.join(suffix);
                    if view.entry(&in_view).is_none() {
                        return Ok(BTreeSet::from([written, in_view]));
                    }
                }
            }
        }
        path_aliases(&written)
    }

    /// Repeated declarations for the same path append compatible entries.
    pub(crate) fn add_private_directory(
        &mut self,
        spec: &PrivateDirectory,
        paths: &ContextPaths,
        layer: usize,
        origin: &str,
    ) -> Result<()> {
        ensure!(
            cfg!(target_os = "linux"),
            "filesystem.private_directory requires Linux bubblewrap"
        );
        let path = expand_path(&spec.path, paths)?;
        let root = rule(
            &path,
            Effect::Allow(Access::Write),
            layer,
            "filesystem.private_directory.path",
            origin,
        )?;
        let real = &root.resolved;
        ensure!(
            real.parent().is_some()
                && !["/proc", "/dev", "/sys"]
                    .iter()
                    .any(|p| real.starts_with(p) || root.written.starts_with(p)),
            "reserved private directory: {}",
            path.display()
        );
        ensure!(
            fs::symlink_metadata(&root.written)
                .with_context(|| format!("private directory {}", path.display()))?
                .is_dir(),
            "private directory must be an existing directory, not a symlink: {}",
            path.display()
        );
        let index = self
            .private_directories
            .iter()
            .position(|v| v.root.written == root.written);
        let index = match index {
            Some(index) => index,
            None => {
                ensure!(
                    !self
                        .private_directories
                        .iter()
                        .any(|v| real.starts_with(&v.root.resolved)
                            || v.root.resolved.starts_with(real)),
                    "overlapping private directory: {}",
                    path.display()
                );
                self.private_directories.push(View {
                    root,
                    entries: BTreeMap::new(),
                });
                self.private_directories.len() - 1
            }
        };
        let view = &mut self.private_directories[index];
        for (names, access, field) in [
            (
                &spec.read_only,
                Access::Read,
                "filesystem.private_directory.read_only",
            ),
            (
                &spec.read_write,
                Access::Write,
                "filesystem.private_directory.read_write",
            ),
        ] {
            for name in names {
                ensure!(
                    Path::new(name).file_name().and_then(|n| n.to_str()) == Some(name.as_str()),
                    "{field} requires a single child name: {name:?}"
                );
                let path = view.root.written.join(name);
                let meta = fs::symlink_metadata(&path)
                    .with_context(|| format!("{field}: {}", path.display()))?;
                ensure!(
                    meta.is_dir() || meta.is_file(),
                    "{field} requires a regular file or directory: {}",
                    path.display()
                );
                let child = rule(&path, Effect::Allow(access), layer, field, origin)?;
                ensure!(
                    child.resolved == view.root.resolved.join(name),
                    "redirected private directory entry: {}",
                    path.display()
                );
                if let Some(previous) = view.entries.insert(child.resolved.clone(), access) {
                    ensure!(
                        previous == access,
                        "conflicting private directory permissions for {}",
                        path.display()
                    );
                } else {
                    self.rules.push(child);
                }
            }
        }
        Ok(())
    }

    /// Contradictory grants cannot be implemented by mounting a host ancestor
    /// or by letting a socket broker resolve an unlisted child on the host.
    pub(crate) fn validate_private_directories(&self, paths: &ContextPaths) -> Result<()> {
        for v in &self.private_directories {
            let root = &v.root.resolved;
            ensure!(
                !self
                    .temporary_tmpfs
                    .iter()
                    .any(|p| p.starts_with(root) || root.starts_with(p)),
                "private directory overlaps private scratch: {}",
                root.display()
            );
            ensure!(
                paths.cwd == *root || !paths.cwd.starts_with(root) || v.entry(&paths.cwd).is_some(),
                "working directory hidden by private directory {}",
                root.display()
            );
            for r in &self.rules {
                if r.effect == Effect::Deny {
                    ensure!(
                        !root.starts_with(&r.resolved),
                        "private directory {} is covered by deny {}",
                        root.display(),
                        r.written.display()
                    );
                    continue;
                }
                ensure!(
                    r.effect != Effect::Override(Access::Socket) || !root.starts_with(&r.resolved),
                    "socket override overlaps private directory {}",
                    root.display()
                );
                for suffix in v
                    .root
                    .paths()
                    .iter()
                    .filter_map(|p| r.written.strip_prefix(p).ok())
                {
                    ensure!(
                        r.resolved == root.join(suffix),
                        "redirected grant in private directory: {}",
                        r.written.display()
                    );
                }
                if r.resolved == *root && matches!(r.effect, Effect::Allow(_)) {
                    continue; // The tmpfs shadows an ordinary grant on the host root.
                }
                if r.resolved.starts_with(root) {
                    let Some((_, access)) = v.entry(&r.resolved) else {
                        bail!(
                            "{} grants an unlisted private directory entry: {}",
                            r.field,
                            r.written.display()
                        );
                    };
                    ensure!(
                        !matches!(
                            r.effect,
                            Effect::Allow(Access::Write) | Effect::Override(Access::Write)
                        ) || *access == Access::Write,
                        "{} conflicts with read_only private directory entry: {}",
                        r.field,
                        r.written.display()
                    );
                }
            }
        }
        Ok(())
    }
}
