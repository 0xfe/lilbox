//! Linux namespace and mount planning for bubblewrap, backed by a seccomp filter.
//! Missing denies are ignored at startup. Ordinary grants are mounted first, then
//! existing exclusions and the overrides inside them, parents before children.

use super::{Backend, SandboxCommand};
use crate::{
    config::{Mode, Network},
    policy::{Policy, canonicalize_future},
    rules::{Access, Effect},
};
use anyhow::{Context, Result, bail};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs::{self, File},
    io::{Seek, Write},
    os::fd::{AsRawFd, FromRawFd},
    path::{Path, PathBuf},
    process::Command,
};

mod seccomp;

/// Stateless Linux backend; per-launch resources live in SandboxCommand.
pub struct Bubblewrap;
/// Fixed launcher location; do not resolve the enforcement tool through child PATH.
pub const EXECUTABLE: &str = "/usr/bin/bwrap";

/// Test subtree membership by path components, not by a string prefix.
fn covered(path: &Path, roots: &BTreeSet<PathBuf>) -> bool {
    roots.iter().any(|root| path.starts_with(root))
}

/// Sort parents before descendants, with lexical ordering to break depth ties.
fn ordered(paths: &BTreeSet<PathBuf>) -> Vec<&PathBuf> {
    let mut paths: Vec<_> = paths.iter().collect();
    paths.sort_by_key(|p| (p.components().count(), *p));
    paths
}

/// Canonical grants and existing exclusions for this launch.
struct Mounts {
    /// Host subtrees exposed read-only unless also covered by a write grant.
    read: BTreeSet<PathBuf>,
    /// Host subtrees eligible for writable binds before exclusions are applied.
    write: BTreeSet<PathBuf>,
    /// Excluded paths. Only overrides can expose anything at or below them.
    deny: BTreeSet<PathBuf>,
}

impl Mounts {
    /// Select rule targets; absent denies were already dropped from the policy.
    fn new(policy: &Policy) -> Result<Self> {
        // Overrides also act as ordinary grants wherever no deny applies, which
        // happens when a child profile disables credential protection.
        let targets = |access: &[Access]| -> BTreeSet<PathBuf> {
            policy
                .rules
                .iter()
                .filter(|rule| match rule.effect {
                    Effect::Allow(given) | Effect::Override(given) => access.contains(&given),
                    Effect::Deny => false,
                })
                .filter(|rule| !rule.escapes(&policy.rules))
                .map(|rule| rule.resolved.clone())
                .collect()
        };
        let mut deny = BTreeSet::new();
        for rule in policy.denies() {
            if rule.resolved == Path::new("/") {
                bail!("bubblewrap cannot deny the filesystem root");
            }
            if rule.resolved.try_exists()? {
                deny.insert(rule.resolved.clone());
            }
        }
        let mut write = targets(&[Access::Write]);
        if let Some(path) = &policy.temporary_tmpfs {
            write.remove(&canonicalize_future(path)?);
        }
        Ok(Self {
            // A socket is only reachable if its path is mounted, and a mounted
            // path is readable, so socket overrides are read grants here.
            read: targets(&[Access::Read, Access::Socket]),
            write,
            deny,
        })
    }

    /// A mount over a parent grant hides that host subtree. Only explicit grants
    /// below the private tmpfs can reintroduce host data, including ancestor pins.
    fn host_covered(&self, policy: &Policy, path: &Path, grants: &BTreeSet<PathBuf>) -> bool {
        grants.iter().any(|grant| {
            path.starts_with(grant)
                && !policy.temporary_tmpfs.as_ref().is_some_and(|root| {
                    path.starts_with(root) && (grant == root || !grant.starts_with(root))
                })
        })
    }

    /// Check baseline/grant write access; callers apply denies and ancestor pins.
    fn writable(&self, policy: &Policy, path: &Path) -> bool {
        (policy.mode == Mode::Open
            && !policy
                .temporary_tmpfs
                .as_ref()
                .is_some_and(|root| path.starts_with(root)))
            || self.host_covered(policy, path, &self.write)
    }

    /// Check baseline/grant visibility before masking excluded subtrees.
    fn visible(&self, policy: &Policy, path: &Path) -> bool {
        self.writable(policy, path) || self.host_covered(policy, path, &self.read)
    }
}

/// Bind a host path at the same sandbox path with the requested write permission.
fn bind(args: &mut Vec<OsString>, path: &Path, write: bool) {
    args.push(if write { "--bind" } else { "--ro-bind" }.into());
    args.push(path.into());
    args.push(path.into());
}

/// Refuse a socket override that the seccomp filter would silently defeat.
fn check_sockets(policy: &Policy) -> Result<()> {
    if policy.service_ipc {
        return Ok(());
    }
    // Without service IPC, seccomp blocks AF_UNIX itself. BPF cannot read the
    // pathname passed to connect, so a single socket cannot be excepted.
    for rule in policy.overrides() {
        if policy.region(&rule.resolved).socket {
            bail!(
                "{} {}: Linux cannot open one Unix socket while runtime.service_ipc = false; set runtime.service_ipc = true, or remove this override",
                rule.field,
                rule.written.display()
            );
        }
    }
    Ok(())
}

/// How one excluded or reopened path is presented inside the sandbox.
enum Cover {
    /// Host path mounted again because an override won.
    Reopened,
    /// Hidden behind an empty mount; true for a directory.
    Masked(bool),
    /// Hidden already, by a parent mask or because nothing exposes it.
    Hidden,
}

/// Mount exclusions and the overrides inside them, parents before children, so
/// that each mount replaces exactly the part of its parent that it covers.
fn cover_denied(
    args: &mut Vec<OsString>,
    policy: &Policy,
    mounts: &Mounts,
    mut empty_fd: impl FnMut() -> Result<String>,
) -> Result<()> {
    // An override's own path may sit below a deny without being a deny itself.
    // Pin reopened ancestors of deeper denies too, or renaming one would move a
    // denied child out from under its mask.
    let mut points: BTreeSet<PathBuf> = mounts.deny.clone();
    points.extend(mounts.read.union(&mounts.write).cloned());
    for deny in &mounts.deny {
        points.extend(deny.ancestors().skip(1).map(Path::to_path_buf));
    }
    points.retain(|path| covered(path, &mounts.deny));

    // Decide which points an override exposes before emitting anything, because
    // a mask's permissions depend on whether something is mounted inside it.
    let mut reopened = BTreeSet::new();
    for path in &points {
        let region = policy.region(path);
        if (region.read || region.write || region.socket) && path.try_exists()? {
            reopened.insert(path.clone());
        }
    }
    let mut done: Vec<(PathBuf, Cover)> = Vec::new();
    for path in ordered(&points) {
        // Something is mounted below this path, so it must exist in the sandbox.
        let passable = reopened.iter().any(|child| child.starts_with(path));
        if reopened.contains(path) {
            bind(args, path, policy.region(path).write);
            done.push((path.clone(), Cover::Reopened));
            continue;
        }
        // Points are parent-first, so the last covering entry is the nearest.
        let exposed = match done.iter().rev().find(|(p, _)| path.starts_with(p)) {
            Some((_, Cover::Reopened)) => true,
            Some(_) => false,
            None => {
                // A closed profile may not mount this path at all. Mask it anyway
                // when passable; bubblewrap would otherwise create a listable one.
                passable
                    || mounts.visible(policy, path)
                    || policy
                        .temporary_tmpfs
                        .as_ref()
                        .is_some_and(|scratch| path.starts_with(scratch))
            }
        };
        if !exposed {
            done.push((path.clone(), Cover::Hidden));
        } else if path.is_dir() {
            // Search permission alone lets programs reach a reopened child by
            // name without listing what else the directory contained.
            args.extend([
                "--perms".into(),
                if passable { "111" } else { "000" }.into(),
                "--tmpfs".into(),
                path.into(),
            ]);
            done.push((path.clone(), Cover::Masked(true)));
        } else {
            args.extend([
                "--perms".into(),
                "000".into(),
                "--ro-bind-data".into(),
                empty_fd()?.into(),
                path.into(),
            ]);
            done.push((path.clone(), Cover::Masked(false)));
        }
    }
    link_overrides(args, policy, &reopened, &done)?;
    // Mount points inside a mask had to be created first; now freeze the masks.
    // Remounting affects only the mask, not the writable binds inside it.
    for (path, cover) in &done {
        if matches!(cover, Cover::Masked(true)) {
            args.extend(["--remount-ro".into(), path.into()]);
        }
    }
    Ok(())
}

/// Recreate symlinks that an override's written path passes through inside a mask;
/// otherwise the reopened path would only be reachable by its resolved name.
fn link_overrides(
    args: &mut Vec<OsString>,
    policy: &Policy,
    reopened: &BTreeSet<PathBuf>,
    done: &[(PathBuf, Cover)],
) -> Result<()> {
    let mut links = BTreeSet::new();
    for rule in policy.overrides() {
        if reopened.contains(&rule.resolved) {
            links.extend(rule.written.ancestors().map(Path::to_path_buf));
        }
    }
    for link in ordered(&links) {
        let nearest = done.iter().rev().find(|(p, _)| link.starts_with(p));
        if matches!(nearest, Some((_, Cover::Masked(true))))
            && fs::symlink_metadata(link).is_ok_and(|m| m.file_type().is_symlink())
        {
            args.push("--symlink".into());
            args.push(fs::read_link(link)?.into());
            args.push(link.into());
        }
    }
    Ok(())
}

/// Build the ordered launcher arguments shared by inspection and execution.
/// Descriptor suppliers allow rendering placeholders without allocating memfds.
fn arguments(
    policy: &Policy,
    mut empty_fd: impl FnMut() -> Result<String>,
    seccomp_fd: &str,
) -> Result<Vec<OsString>> {
    seccomp::filter(policy.network, policy.service_ipc)?; // Also reject unsupported syscall ABIs.
    if policy.mode == Mode::Closed && !policy.basic_runtime {
        bail!(
            "bubblewrap requires runtime.basic=true in closed mode; refusing to grant implicit execution"
        );
    }
    if !policy.keychain {
        bail!(
            "runtime.keychain=false is macOS-only; Linux service IPC is controlled by runtime.service_ipc"
        );
    }
    check_sockets(policy)?;
    let mounts = Mounts::new(policy)?;
    // These trees must never expose host processes, devices, or kernel controls.
    for grant in mounts.read.iter().chain(&mounts.write).chain(&mounts.deny) {
        if ["/proc", "/dev", "/sys"]
            .iter()
            .any(|root| grant.starts_with(root))
        {
            bail!(
                "bubblewrap reserves /proc, /dev and /sys for its private runtime; unsupported policy path {}",
                grant.display()
            );
        }
    }
    let mut args: Vec<OsString> = [
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        // The host's terminal process group is outside the PID namespace.
        // Detach its controlling session while retaining the stdio descriptors;
        // otherwise interactive dash can fail restoring an invisible group.
        "--new-session",
        "--cap-drop",
        "ALL",
    ]
    .into_iter()
    .map(Into::into)
    .collect();
    if policy.network == Network::Deny {
        args.push("--unshare-net".into());
    }
    if policy.mode == Mode::Open {
        bind(&mut args, Path::new("/"), true);
    } else {
        // Retain symlinks such as /lib -> usr/lib. Binding both spellings as
        // independent trees could expose a denied descendant via the other one.
        let mut links = BTreeSet::new();
        let mut pending: Vec<_> = policy
            .rules
            .iter()
            .filter(|rule| rule.effect != Effect::Deny && !rule.escapes(&policy.rules))
            .flat_map(|rule| rule.paths().map(Clone::clone))
            .collect();
        while let Some(path) = pending.pop() {
            for prefix in path.ancestors() {
                if fs::symlink_metadata(prefix).is_ok_and(|m| m.file_type().is_symlink())
                    && links.insert(prefix.to_path_buf())
                {
                    let target = fs::read_link(prefix)?;
                    pending.push(
                        prefix
                            .parent()
                            .context("symlink without parent")?
                            .join(&target),
                    );
                }
            }
        }
        for link in ordered(&links) {
            if covered(link, &mounts.deny) {
                continue;
            }
            args.push("--symlink".into());
            args.push(fs::read_link(link)?.into());
            args.push(link.into());
        }
    }
    // Pins prevent ancestor renames. Only bind already-granted host trees;
    // binding a synthetic ancestor in closed mode would leak ungranted files.
    let mut bindings: BTreeSet<_> = mounts.read.union(&mounts.write).cloned().collect();
    if let Some(path) = &policy.temporary_tmpfs {
        bindings.insert(path.clone());
    }
    for deny in &mounts.deny {
        bindings.extend(
            deny.ancestors()
                .skip(1)
                .filter(|p| p.parent().is_some() && p.is_dir() && mounts.visible(policy, p))
                .map(Path::to_path_buf),
        );
    }
    // Parent-first bindings prevent a later parent mount from undoing a child grant.
    for path in ordered(&bindings) {
        if covered(path, &mounts.deny) {
            continue;
        }
        if policy.temporary_tmpfs.as_ref() == Some(path) {
            args.extend([
                "--perms".into(),
                "700".into(),
                "--tmpfs".into(),
                path.into(),
            ]);
            continue;
        }
        let writable = mounts.writable(policy, path);
        if path.try_exists()? {
            bind(&mut args, path, writable);
        } else if writable {
            args.extend(["--bind-try".into(), path.into(), path.into()]);
        }
    }
    args.extend(
        [
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/sys",
            "--remount-ro",
            "/sys",
        ]
        .map(Into::into),
    );
    cover_denied(&mut args, policy, &mounts, &mut empty_fd)?;
    if policy.mode == Mode::Closed {
        args.extend(["--remount-ro".into(), "/".into()]);
    }
    args.extend(["--seccomp".into(), seccomp_fd.into(), "--".into()]);
    // Rebound siblings and symlink text also enter the rendered policy, even
    // when they were discovered from the filesystem rather than profile fields.
    for arg in &args {
        let text = arg
            .to_str()
            .context("bubblewrap policy paths must be UTF-8")?;
        if text.chars().any(char::is_control) {
            bail!("control character in bubblewrap policy path");
        }
    }
    Ok(args)
}

/// Store policy bytes in an anonymous file positioned for bubblewrap to read.
/// It remains close-on-exec until the launch layer explicitly preserves it.
fn memory_file(name: &std::ffi::CStr, data: &[u8]) -> Result<File> {
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd == -1 {
        return Err(std::io::Error::last_os_error())
            .context("cannot create bubblewrap policy descriptor");
    }
    // SAFETY: memfd_create returned a fresh valid descriptor; File becomes its
    // sole owner and closes it on any later setup error.
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(data)?;
    file.rewind()?;
    Ok(file)
}

impl Backend for Bubblewrap {
    /// Render shell-quoted diagnostic text; execution uses the original argv vector.
    fn render(&self, policy: &Policy) -> Result<String> {
        let args = arguments(policy, || Ok("<empty-file-fd>".into()), "<seccomp-fd>")?;
        let mut output = format!(
            "# bubblewrap arguments; fd placeholders are supplied by lilbox\n# seccomp: {}; runtime.service_ipc={}\n{}",
            seccomp::description(policy.network),
            policy.service_ipc,
            EXECUTABLE
        );
        for arg in args {
            output.push_str(if arg.to_string_lossy().starts_with("--") {
                "\n  "
            } else {
                " "
            });
            output.push('\'');
            output.push_str(&arg.to_string_lossy().replace('\'', "'\\''"));
            output.push('\'');
        }
        output.push('\n');
        Ok(output)
    }

    /// Allocate filter/mask descriptors and retain their owners through exec.
    fn command(&self, policy: &Policy) -> Result<SandboxCommand> {
        if !Path::new(EXECUTABLE).is_file() {
            bail!("/usr/bin/bwrap is unavailable; install bubblewrap; refusing to run unsandboxed");
        }
        let filter = memory_file(
            c"lilbox-seccomp",
            &seccomp::filter(policy.network, policy.service_ipc)?,
        )?;
        let filter_fd = filter.as_raw_fd().to_string();
        let mut files = vec![filter];
        let args = arguments(
            policy,
            || {
                let empty = memory_file(c"lilbox-empty", &[])?;
                let fd = empty.as_raw_fd().to_string();
                files.push(empty);
                Ok(fd)
            },
            &filter_fd,
        )?;
        let mut command = Command::new(EXECUTABLE);
        command.args(args);
        Ok(SandboxCommand { command, files })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config, policy::ContextPaths};

    /// Deny ancestor pins must not restore host data hidden by a private tmpfs,
    /// even when a broader workspace/root grant covers its mount location.
    #[test]
    fn private_tmpfs_hides_parent_grants_but_allows_explicit_children() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(fixture.path()).unwrap();
        let scratch = root.join("scratch");
        let hidden = scratch.join("hidden");
        let exposed = scratch.join("exposed");
        fs::create_dir_all(&hidden).unwrap();
        fs::create_dir(&exposed).unwrap();
        fs::write(hidden.join("secret"), "fixture").unwrap();
        let paths = ContextPaths {
            home: root.join("home"),
            cwd: root.clone(),
            config: root.join("config"),
            temporary: scratch.clone(),
        };
        for mode in ["closed", "open"] {
            let profile = config::parse(&format!(
                "version=1\nmode='{mode}'\n[filesystem]\nprotect_credentials=false\nallow_write=['${{CWD}}']\nallow_read=['scratch/exposed']\ndeny=['scratch/hidden/secret']\n[runtime]\nbasic=true\ntemporary_directory=true\ntemp_dir='private'"
            )).unwrap();
            let policy = Policy::resolve(&profile, &paths).unwrap();
            let args = arguments(&policy, || Ok("10".into()), "11").unwrap();
            let host_binds: BTreeSet<_> = args
                .windows(3)
                .filter(|args| args[0] == "--bind" || args[0] == "--ro-bind")
                .map(|args| PathBuf::from(&args[1]))
                .collect();
            assert!(!host_binds.contains(&scratch));
            assert!(!host_binds.contains(&hidden));
            assert!(host_binds.contains(&exposed));
            assert!(
                args.windows(2)
                    .any(|args| args[0] == "--tmpfs" && args[1] == scratch)
            );
        }
    }
}
