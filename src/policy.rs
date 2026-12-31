//! Portable permissions and path resolution shared by inspection and execution.
//! Preserve lexical and canonical aliases so symlinks cannot bypass path denies.

use crate::{
    config::{Filesystem, Mode, Network, Profile},
    rules::{Access, BUILT_IN_LAYER, Effect, Rule, validate_override},
};
use anyhow::{Context, Result, bail};
use std::{
    collections::BTreeSet,
    fs,
    path::{Component, Path, PathBuf},
};

/// Fixed private-path inventory, expanded against the launch home and CWD.
/// This is not a recursive secret scan; unlisted copies and hard links can remain.
pub const CREDENTIAL_PATHS: &[&str] = &[
    "~/.ssh",
    "~/.aws",
    "~/.azure",
    "~/.gnupg",
    "~/.kube",
    "~/.config/gcloud",
    "~/.config/gh",
    "~/.config/hub",
    "~/.config/op",
    "~/.local/share/keyrings",
    "~/.local/share/kwalletd",
    "~/.config/1Password",
    "~/.config/google-chrome",
    "~/.config/chromium",
    "~/.mozilla",
    "~/.password-store",
    "~/.docker/config.json",
    // Docker engine sockets: API access usually allows mounting any host path.
    // /var/run/docker.sock on macOS is a symlink into ~/.docker/run, so connecting
    // through it is already denied. Listing it would only make overrides harder:
    // they would have to beat both spellings. Linux uses /run/docker.sock.
    "~/.docker/run",
    "~/.docker/sandboxes",
    "~/.docker/mutagen",
    "~/Library/Containers/com.docker.docker",
    "~/.orbstack/run",
    "~/.colima",
    "~/.rd/docker.sock",
    "/run/docker.sock",
    "~/.netrc",
    "~/.npmrc",
    "~/.pypirc",
    "~/.git-credentials",
    "~/.vault-token",
    "~/.terraform.d/credentials.tfrc.json",
    "~/.cargo/credentials",
    "~/.cargo/credentials.toml",
    "~/.gradle/gradle.properties",
    "~/.m2/settings.xml",
    "~/.config/containers/auth.json",
    "~/.config/rclone/rclone.conf",
    "~/.config/pypoetry/auth.toml",
    "~/.config/pip/pip.conf",
    "~/.pip/pip.conf",
    "~/Library/Application Support/pypoetry/auth.toml",
    "~/Library/Application Support/pip/pip.conf",
    "~/.config/sops/age",
    "~/.config/age",
    "~/Private",
    "~/Library/Keychains",
    "~/Library/Group Containers/2BUA8C4S2C.com.1password",
    "~/Library/Application Support/1Password",
    "~/Library/Application Support/Google/Chrome",
    "~/Library/Application Support/Firefox",
    "~/Library/Safari",
    "~/Library/Mail",
    "~/Library/Messages",
    "~/.bash_history",
    "~/.zsh_history",
    "~/.python_history",
    "~/.local/share/fish/fish_history",
    "${CWD}/.env",
    "${CWD}/.env.local",
];

/// Absolute launch locations used for expansion, protection, and normalization.
#[derive(Debug, Clone)]
pub struct ContextPaths {
    /// Parent user's home; setting HOME does not itself grant filesystem access.
    pub home: PathBuf,
    /// Launch working directory, also the base for relative profile paths.
    pub cwd: PathBuf,
    /// Selected configuration directory, denied subject to Linux's existence check.
    pub config: PathBuf,
    /// Selected scratch path; private macOS previews use a launch-time placeholder.
    pub temporary: PathBuf,
}

/// Backend-independent permissions with deterministic, deduplicated path sets.
#[derive(Debug)]
pub struct Policy {
    /// Baseline for operations not covered by a more specific rule.
    pub mode: Mode,
    /// Effective network setting after mode-dependent defaults.
    pub network: Network,
    /// Every path rule from the chain; `rules` decides which one wins.
    pub rules: Vec<Rule>,
    /// Linux startup exclusions that were absent and therefore not enforced.
    pub ignored_denies: BTreeSet<PathBuf>,
    /// Whether the profile explicitly enables ordinary runtime operations.
    pub basic_runtime: bool,
    /// Enables shared path denies and backend-specific credential restrictions.
    pub protect_credentials: bool,
    /// Suppress Unix service IPC independently of Internet sockets.
    pub service_ipc: bool,
    /// Layer that last set `service_ipc`; later socket overrides may beat it.
    pub service_ipc_layer: usize,
    /// Whether macOS security/keychain services may be reached.
    pub keychain: bool,
    /// Whether the desktop clipboard may be read and changed.
    pub clipboard: bool,
    /// Whether a profile asked for `clipboard` explicitly. Linux cannot separate it
    /// from other desktop access, so it rejects requests that it cannot honor.
    pub clipboard_explicit: bool,
    /// Private directory roots and their selected host children.
    pub(crate) private_directories: Vec<crate::private_directory::View>,
    /// Mount a fresh Linux tmpfs here; no host directory is created or reused.
    pub temporary_tmpfs: Option<PathBuf>,
}

impl Policy {
    /// Snapshot missing exclusions without creating host placeholders or freezing parents.
    /// Other I/O errors still fail; missing names can become accessible later in this run.
    pub fn ignore_missing_denies(&mut self) -> Result<()> {
        let mut retained = Vec::new();
        for rule in std::mem::take(&mut self.rules) {
            if rule.effect == Effect::Deny && !rule.resolved.try_exists()? {
                self.ignored_denies.insert(rule.resolved);
            } else {
                retained.push(rule);
            }
        }
        self.rules = retained;
        Ok(())
    }

    /// Find symlinks on the way to a denied path that a sandboxed program can
    /// replace. A mount cannot cover a link, so Linux cannot protect it; once
    /// replaced, the next launch would no longer know the deny's original target.
    #[cfg(target_os = "linux")]
    pub fn replaceable_links(&self) -> BTreeSet<PathBuf> {
        use std::os::unix::ffi::OsStrExt;
        let writable = |directory: &Path| {
            let Ok(directory) = fs::canonicalize(directory) else {
                return false;
            };
            let Ok(text) = std::ffi::CString::new(directory.as_os_str().as_bytes()) else {
                return false;
            };
            // Both the policy and the user's own permissions must allow it.
            self.region(&directory).write && unsafe { libc::access(text.as_ptr(), libc::W_OK) } == 0
        };
        self.denies()
            .flat_map(|rule| rule.written.ancestors())
            .filter(|path| path.is_symlink() && path.parent().is_some_and(writable))
            .map(Path::to_path_buf)
            .collect()
    }

    /// Permanently deny one of lilbox's own configuration paths.
    pub fn protect(&mut self, path: &Path) -> Result<()> {
        self.rules.push(Rule {
            locked: true,
            ..rule(
                path,
                Effect::Deny,
                BUILT_IN_LAYER,
                "configuration",
                "mandatory configuration protection",
            )?
        });
        Ok(())
    }

    /// Resolve a standalone profile; inherited ones need `resolve_layers`.
    pub fn resolve(profile: &Profile, paths: &ContextPaths) -> Result<Self> {
        let layer = Layer {
            origin: "profile".into(),
            filesystem: profile.filesystem.clone(),
            sets_network: profile.network.is_some(),
            sets_service_ipc: true,
            sets_clipboard: profile.runtime.clipboard.is_some(),
        };
        Self::resolve_layers(profile, &[layer], ("built-in", "built-in"), paths)
    }

    /// Collect rules from each profile, root first, then built-in and scratch rules.
    /// `profile` holds the merged settings; `origins` label where credential
    /// protection and scratch storage were configured. The loader separately
    /// protects individual inherited profile files.
    pub fn resolve_layers(
        profile: &Profile,
        layers: &[Layer],
        origins: (&str, &str),
        paths: &ContextPaths,
    ) -> Result<Self> {
        let last = |set: fn(&Layer) -> bool| layers.iter().rposition(set).map_or(0, |i| i + 1);
        let mut policy = Self {
            mode: profile.mode,
            network: profile.network.unwrap_or(if profile.mode == Mode::Open {
                Network::Allow
            } else {
                Network::Deny
            }),
            rules: Vec::new(),
            ignored_denies: BTreeSet::new(),
            basic_runtime: profile.runtime.basic,
            protect_credentials: profile.filesystem.protect_credentials,
            service_ipc: profile.runtime.service_ipc,
            service_ipc_layer: last(|l| l.sets_service_ipc),
            keychain: profile.runtime.keychain,
            // As with sockets, a later profile's `service_ipc = false` closes it.
            clipboard: match profile.runtime.clipboard {
                Some(open) => {
                    open && (profile.runtime.service_ipc
                        || last(|l| l.sets_clipboard) >= last(|l| l.sets_service_ipc))
                }
                None => profile.mode == Mode::Open && profile.runtime.service_ipc,
            },
            clipboard_explicit: profile.runtime.clipboard.is_some(),
            temporary_tmpfs: None,
            private_directories: Vec::new(),
        };
        for (index, layer) in layers.iter().enumerate() {
            for directory in &layer.filesystem.private_directory {
                policy.add_private_directory(directory, paths, index + 1, &layer.origin)?;
            }
            for (field, inputs, effect) in layer.filesystem.rules() {
                for input in inputs {
                    policy.rules.push(rule(
                        &expand_path(input, paths)?,
                        effect,
                        index + 1,
                        field,
                        &layer.origin,
                    )?);
                }
            }
        }
        if profile.runtime.temporary_directory {
            policy.rules.push(rule(
                &paths.temporary,
                Effect::Allow(Access::Write),
                BUILT_IN_LAYER,
                "runtime.temporary_directory",
                origins.1,
            )?);
            let mut scratch_paths = paths.clone();
            if cfg!(target_os = "linux")
                && crate::temporary::select(profile, &mut scratch_paths)?
                    == crate::temporary::Kind::Private
            {
                policy.temporary_tmpfs = Some(paths.temporary.clone());
            }
        }
        let credentials = if policy.protect_credentials || policy.overrides().next().is_some() {
            credential_rules(&policy, paths, origins.0)?
        } else {
            Vec::new()
        };
        if policy.protect_credentials {
            policy.rules.extend(credentials.iter().cloned());
        }
        // Protect configuration against changes that weaken later runs. Linux
        // omits this exclusion if the directory is absent at startup.
        policy.protect(&paths.config)?;
        // Protect an existing project policy even when -p selected another profile.
        // Linux's documented absent-deny limitation also applies to this pathname.
        policy.protect(&paths.cwd.join(".lilbox/profile.toml"))?;
        policy.validate_private_directories(paths)?;
        policy.validate_overrides(&credentials, last(|l| l.sets_network))?;
        Ok(policy)
    }

    /// Refuse overrides that could never work, rather than silently ignoring them.
    fn validate_overrides(&self, credentials: &[Rule], network_layer: usize) -> Result<()> {
        // Include the inventory even when disabled; see `validate_override`.
        let denies: Vec<_> = self.denies().chain(credentials).cloned().collect();
        for rule in self.overrides() {
            validate_override(rule, &denies, self.service_ipc).map_err(anyhow::Error::msg)?;
            // A child may turn networking off under an inherited socket override,
            // but one profile asking for both is a mistake.
            if rule.effect == Effect::Override(Access::Socket)
                && self.network == Network::Deny
                && rule.layer >= network_layer
            {
                bail!(
                    "{} {}: network = \"deny\" blocks all sockets; set network = \"allow\"",
                    rule.field,
                    rule.written.display()
                );
            }
        }
        Ok(())
    }
}

/// One profile's own path rules, before merging, for precedence decisions.
#[derive(Debug)]
pub struct Layer {
    /// Profile label shown in explanations.
    pub origin: String,
    /// Only the lists written in this profile, not inherited ones.
    pub filesystem: Filesystem,
    /// Whether this profile sets `network` explicitly.
    pub sets_network: bool,
    /// Whether this profile sets `runtime.service_ipc` explicitly.
    pub sets_service_ipc: bool,
    /// Whether this profile sets `runtime.clipboard` explicitly.
    pub sets_clipboard: bool,
}

/// Resolve one expanded path into a rule, following existing symlinks.
pub(crate) fn rule(
    path: &Path,
    effect: Effect,
    layer: usize,
    field: &'static str,
    origin: &str,
) -> Result<Rule> {
    let (written, resolved) = spellings(path)?;
    Ok(Rule {
        effect,
        written,
        resolved,
        layer,
        locked: false,
        field,
        origin: origin.into(),
    })
}

/// Build the credential inventory as the earliest layer.
fn credential_rules(policy: &Policy, paths: &ContextPaths, origin: &str) -> Result<Vec<Rule>> {
    let mut rules = Vec::new();
    for &input in CREDENTIAL_PATHS {
        let path = expand_path(input, paths)?;
        let system_socket = input == "/run/docker.sock";
        if let Some(rule) = credential_rule(policy, &path, origin, system_socket)
            .with_context(|| format!("cannot resolve protected path {}", path.display()))?
        {
            rules.push(rule);
        }
    }
    Ok(rules)
}

/// A stopped service may leave a dangling socket alias. Keep that lexical deny
/// so Linux can report it with other absent denies. Home credentials and user
/// rules always go through ordinary path resolution.
fn credential_rule(
    policy: &Policy,
    path: &Path,
    origin: &str,
    system_socket: bool,
) -> Result<Option<Rule>> {
    let field = "filesystem.protect_credentials";
    if system_socket && fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink()) {
        match path.try_exists() {
            Ok(true) => {}
            Ok(false) => {
                return Ok(Some(Rule {
                    effect: Effect::Deny,
                    written: path.into(),
                    resolved: path.into(),
                    layer: BUILT_IN_LAYER,
                    locked: false,
                    field,
                    origin: origin.into(),
                }));
            }
            Err(error) => {
                if cfg!(target_os = "linux")
                    && error.raw_os_error() == Some(libc::EACCES)
                    && private_socket_is_isolated(policy, path)?
                {
                    return Ok(None);
                }
                return Err(error.into());
            }
        }
    }
    rule(path, Effect::Deny, BUILT_IN_LAYER, field, origin).map(Some)
}

/// The target itself cannot be inspected. Only rely on independent enforcement:
/// a closed mount tree excludes both names and seccomp blocks Unix sockets.
/// Include scratch and both spellings of every grant. If even the target's
/// containing directory cannot be resolved, propagate the lookup error.
fn private_socket_is_isolated(policy: &Policy, link: &Path) -> Result<bool> {
    if policy.mode != Mode::Closed
        || policy.service_ipc
        || policy
            .overrides()
            .any(|r| r.effect == Effect::Override(Access::Socket))
    {
        return Ok(false);
    }
    let parent = link.parent().context("socket alias has no parent")?;
    let alias = fs::canonicalize(parent)?.join(link.file_name().context("missing socket name")?);
    let target = parent.join(fs::read_link(link)?);
    let directory = fs::canonicalize(target.parent().context("socket target has no parent")?)?;
    let intersects = |grant: &Path| {
        [link, &alias, &directory]
            .iter()
            .any(|path| path.starts_with(grant) || grant.starts_with(path))
    };
    Ok(!policy
        .rules
        .iter()
        .filter(|r| r.effect != Effect::Deny)
        .flat_map(Rule::paths)
        .any(|grant| intersects(grant)))
}

/// Require text paths because native policy renderers serialize them as text.
fn path_text(path: &Path) -> Result<&str> {
    path.to_str().context("policy paths must be valid UTF-8")
}

/// Expand the supported home/CWD prefixes and resolve both filesystem spellings.
/// Relative paths use launch CWD, including paths inherited from another profile.
pub fn resolve_path(input: &str, paths: &ContextPaths) -> Result<BTreeSet<PathBuf>> {
    path_aliases(&expand_path(input, paths)?)
}

/// Expand a configured path while retaining the selected spelling for validation.
pub fn expand_path(input: &str, paths: &ContextPaths) -> Result<PathBuf> {
    if input.is_empty() {
        bail!("empty policy path");
    }
    let expanded = if input == "~" || input == "${HOME}" {
        paths.home.clone()
    } else if let Some(rest) = input
        .strip_prefix("~/")
        .or_else(|| input.strip_prefix("${HOME}/"))
    {
        paths.home.join(rest)
    } else if input == "${CWD}" {
        paths.cwd.clone()
    } else if let Some(rest) = input.strip_prefix("${CWD}/") {
        paths.cwd.join(rest)
    } else {
        if input.starts_with('~') || input.contains("${") {
            bail!("unsupported path expansion: {input}");
        }
        paths.cwd.join(input)
    };
    Ok(expanded)
}

/// Keep both spellings: /tmp and /private/tmp, symlink targets, and not-yet-created
/// descendants of existing symlinks. Reject .. rather than changing its meaning
/// when it follows a symlink.
pub fn path_aliases(path: &Path) -> Result<BTreeSet<PathBuf>> {
    let (lexical, canonical) = spellings(path)?;
    Ok(BTreeSet::from([lexical, canonical]))
}

/// Validate a path and return it as written, then with symlinks resolved.
fn spellings(path: &Path) -> Result<(PathBuf, PathBuf)> {
    let lexical = lexical_path(path)?;
    let canonical = canonicalize_future(&lexical)?;
    path_text(&canonical)?;
    Ok((lexical, canonical))
}

/// Validate and normalize a spelling without touching the host filesystem.
pub(crate) fn lexical_path(path: &Path) -> Result<PathBuf> {
    let text = path_text(path)?;
    if !path.is_absolute()
        || text.chars().any(char::is_control)
        || path.components().any(|part| part == Component::ParentDir)
    {
        bail!(
            "policy paths must be absolute and contain no '..' or control characters: {}",
            path.display()
        );
    }
    Ok(path.components().collect())
}

/// Resolve existing symlink ancestors while retaining nonexistent suffixes.
/// A dangling symlink is an error, not a suffix we can safely append unchanged.
pub(crate) fn canonicalize_future(path: &Path) -> Result<PathBuf> {
    match fs::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if fs::symlink_metadata(path).is_ok() {
                bail!("dangling symlink in policy path: {}", path.display());
            }
            let parent = path.parent().context("cannot resolve filesystem root")?;
            Ok(canonicalize_future(parent)?
                .join(path.file_name().context("missing path component")?))
        }
        Err(error) => {
            Err(error).with_context(|| format!("cannot resolve policy path {}", path.display()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Closed schema defaults grant no capabilities and reject ambiguous path syntax.
    #[test]
    fn closed_defaults_grant_nothing() {
        let root = tempfile::tempdir().unwrap();
        let paths = ContextPaths {
            home: root.path().into(),
            cwd: root.path().into(),
            config: root.path().join("config"),
            temporary: root.path().join("tmp"),
        };
        let p = Policy::resolve(
            &crate::config::parse("version = 1\nmode = 'closed'").unwrap(),
            &paths,
        )
        .unwrap();
        assert_eq!(p.network, Network::Deny);
        assert!(p.rules.iter().all(|r| r.effect == Effect::Deny) && !p.basic_runtime);
        assert!(p.paths(Effect::Deny).contains(&paths.config));
        assert!(resolve_path("../escape", &paths).is_err());
        assert!(resolve_path("${OTHER}/key", &paths).is_err());
        assert!(resolve_path("~someone/key", &paths).is_err());
        assert!(resolve_path("/tmp/a\nrule", &paths).is_err());
    }

    /// Exercise the kernel lookup with a fixture instead of the host's engine.
    #[cfg(target_os = "linux")]
    #[test]
    fn private_engine_socket_requires_both_filesystem_and_ipc_isolation() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = tempfile::tempdir().unwrap();
        let paths = ContextPaths {
            home: root.path().into(),
            cwd: root.path().into(),
            config: root.path().join("config"),
            temporary: root.path().join("tmp"),
        };
        let profile = crate::config::parse(
            "version=1\nmode='closed'\nnetwork='allow'\n[filesystem]\nprotect_credentials=false\n[runtime]\nservice_ipc=false",
        )
        .unwrap();
        let mut policy = Policy::resolve(&profile, &paths).unwrap();
        let private = root.path().join("private");
        let target = private.join("engine.sock");
        let alias = root.path().join("engine.sock");
        fs::create_dir(&private).unwrap();
        symlink("private/engine.sock", &alias).unwrap();

        // A stopped service can leave the system link dangling.
        let deny = credential_rule(&policy, &alias, "test", true)
            .unwrap()
            .unwrap();
        assert_eq!(deny.resolved, alias);
        assert!(credential_rule(&policy, &alias, "test", false).is_err());
        // Only metadata is inspected by the policy builder.
        fs::write(&target, []).unwrap();
        let deny = credential_rule(&policy, &alias, "test", true)
            .unwrap()
            .unwrap();
        assert_eq!(deny.resolved, fs::canonicalize(&target).unwrap());

        assert!(private_socket_is_isolated(&policy, &alias).unwrap());
        policy.mode = Mode::Open;
        assert!(!private_socket_is_isolated(&policy, &alias).unwrap());
        policy.mode = Mode::Closed;
        policy.service_ipc = true;
        assert!(!private_socket_is_isolated(&policy, &alias).unwrap());
        policy.service_ipc = false;
        for (path, effect) in [
            (root.path(), Effect::Allow(Access::Read)),
            (private.as_path(), Effect::Allow(Access::Write)),
            (private.join("child").as_path(), Effect::Allow(Access::Read)),
            (
                root.path().join("other.sock").as_path(),
                Effect::Override(Access::Socket),
            ),
        ] {
            policy
                .rules
                .push(rule(path, effect, 1, "test", "test").unwrap());
            assert!(!private_socket_is_isolated(&policy, &alias).unwrap());
            policy.rules.pop();
        }

        fs::set_permissions(&private, fs::Permissions::from_mode(0o000)).unwrap();
        // Root may retain DAC_OVERRIDE. The selection checks above still run.
        if alias
            .try_exists()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
        {
            assert!(
                credential_rule(&policy, &alias, "test", true)
                    .unwrap()
                    .is_none()
            );
            assert!(credential_rule(&policy, &alias, "test", false).is_err());
            policy.service_ipc = true;
            assert!(credential_rule(&policy, &alias, "test", true).is_err());
        }
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// Future descendants must follow existing aliases without accepting dangling links.
    #[cfg(unix)]
    #[test]
    fn resolves_existing_symlink_ancestors_and_rejects_dangling_links() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let real = fs::canonicalize(root.path()).unwrap();
        fs::create_dir(root.path().join("real")).unwrap();
        symlink(root.path().join("real"), root.path().join("link")).unwrap();
        let aliases = path_aliases(&root.path().join("link/future/key")).unwrap();
        assert!(aliases.contains(&real.join("real/future/key")));
        symlink(root.path().join("missing"), root.path().join("dangling")).unwrap();
        assert!(path_aliases(&root.path().join("dangling/key")).is_err());
    }
}
