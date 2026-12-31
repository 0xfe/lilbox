//! Strict profile parsing, inheritance/provenance, and source validation.
//! Merge raw TOML before applying defaults so omitted child fields stay omitted.

use crate::rules::{Access, Effect};
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

/// Platform-specific online coding profile, extending the closed isolated baseline.
#[cfg(target_os = "macos")]
pub const DEFAULT_PROFILE: &str = include_str!("../profiles/macos/default.toml");
#[cfg(not(target_os = "macos"))]
pub const DEFAULT_PROFILE: &str = include_str!("../profiles/linux/default.toml");
/// Open baseline, also available without installed profiles.
pub const PERMISSIVE_PROFILE: &str = include_str!("../profiles/permissive.toml");
/// Closed starter and embedded inheritance fallback for the current platform.
#[cfg(target_os = "macos")]
pub const ISOLATED_PROFILE: &str = include_str!("../profiles/macos/isolated.toml");
#[cfg(not(target_os = "macos"))]
pub const ISOLATED_PROFILE: &str = include_str!("../profiles/linux/isolated.toml");

/// Pi coding agent profile; state handling differs because Linux cannot grant
/// writing a lock file that does not exist yet beside read-only settings.
#[cfg(target_os = "macos")]
pub const PI_PROFILE: &str = include_str!("../profiles/macos/pi.toml");
#[cfg(not(target_os = "macos"))]
pub const PI_PROFILE: &str = include_str!("../profiles/linux/pi.toml");

/// Every shipped profile with its embedded text, used when its file is absent.
pub const SHIPPED_PROFILES: &[(&str, &str)] = &[
    ("default", DEFAULT_PROFILE),
    ("permissive", PERMISSIVE_PROFILE),
    ("isolated", ISOLATED_PROFILE),
    ("pi", PI_PROFILE),
];

/// Look up the embedded text of a shipped profile by exact name.
pub fn embedded_profile(name: &str) -> Option<&'static str> {
    SHIPPED_PROFILES
        .iter()
        .find(|(shipped, _)| *shipped == name)
        .map(|(_, text)| *text)
}

/// Baseline permissions before explicit grants, denies, and runtime capabilities.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Permit operations unless restricted by the policy or backend hardening.
    #[default]
    Open,
    /// Require explicit grants, including the basic runtime needed by programs.
    Closed,
}

/// Keep network policy separate from filesystem permissions so later backends
/// can implement proxy or endpoint restrictions without changing path rules.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// Permit network access, including reachable Unix sockets.
    Allow,
    /// Block network access using the backend's socket and namespace restrictions.
    Deny,
}

/// Typed schema for a single document or a fully merged inheritance chain.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Required schema version, validated independently in every source file.
    pub version: u32,
    /// Parent profile name; removed during resolution before the final parse.
    pub extends: Option<String>,
    /// Default permission baseline when no more specific rule applies.
    #[serde(default)]
    pub mode: Mode,
    /// Omission follows the final mode, unless an ancestor explicitly set it.
    pub network: Option<Network>,
    /// Path grants and exclusions, expanded later against the launch context.
    #[serde(default)]
    pub filesystem: Filesystem,
    /// Rules for reconstructing the environment passed to the target.
    #[serde(default)]
    pub environment: Environment,
    /// Optional execution and scratch-storage capabilities.
    #[serde(default)]
    pub runtime: Runtime,
}

/// Unexpanded path rules; denies beat all grants except qualifying overrides.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Filesystem {
    /// Add the shared credential/private-path deny list; enabled by default.
    pub protect_credentials: bool,
    /// Subtrees that may be read and mapped as executable code.
    pub allow_read: Vec<String>,
    /// Subtrees that may also be modified; these include read access.
    pub allow_write: Vec<String>,
    /// Per-run writable Linux directories containing selected host entries.
    pub private_directory: Vec<PrivateDirectory>,
    /// Subtrees excluded even when covered by a broader grant.
    pub deny: Vec<String>,
    /// Exceptions to denies from the same or an earlier profile.
    #[serde(rename = "override")]
    pub overrides: Overrides,
}

/// Mount selected immediate children of a host directory into a fresh Linux tmpfs.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateDirectory {
    /// Directory to present at the same path inside the sandbox.
    pub path: String,
    /// Existing host children mounted read-only.
    #[serde(default)]
    pub read_only: Vec<String>,
    /// Existing host children mounted read-write.
    #[serde(default)]
    pub read_write: Vec<String>,
}

impl Filesystem {
    /// Every path list with its configuration key and effect.
    pub fn rules(&self) -> [(&'static str, &[String], Effect); 6] {
        use Access::{Read, Socket, Write};
        use Effect::{Allow, Deny, Override};
        let exceptions = &self.overrides;
        [
            ("filesystem.allow_read", &self.allow_read, Allow(Read)),
            ("filesystem.allow_write", &self.allow_write, Allow(Write)),
            ("filesystem.deny", &self.deny, Deny),
            (
                "filesystem.override.allow_read",
                &exceptions.allow_read,
                Override(Read),
            ),
            (
                "filesystem.override.allow_write",
                &exceptions.allow_write,
                Override(Write),
            ),
            (
                "filesystem.override.allow_sockets",
                &exceptions.allow_sockets,
                Override(Socket),
            ),
        ]
    }
}

/// Grants that may beat a deny; see `rules::Rule::beats` for the exact condition.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Overrides {
    /// Denied subtrees to make readable again.
    pub allow_read: Vec<String>,
    /// Denied subtrees to make writable again; includes reading.
    pub allow_write: Vec<String>,
    /// Unix sockets, or directories of them, to make connectable again.
    pub allow_sockets: Vec<String>,
}

impl Default for Filesystem {
    /// Protect credentials without adding any explicit filesystem grants.
    fn default() -> Self {
        Self {
            protect_credentials: true,
            private_directory: vec![],
            allow_read: vec![],
            allow_write: vec![],
            deny: vec![],
            overrides: Overrides::default(),
        }
    }
}

/// Environment selection rules, applied before mandatory launch normalization.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Environment {
    /// Omission inherits ordinary variables only when the final mode is open.
    pub inherit: Option<bool>,
    /// Preserve inherited proxy URLs with userinfo only when explicitly enabled.
    pub keep_proxy_credentials: bool,
    /// Whole-name globs with * and ? to retain from the parent.
    pub keep: Vec<String>,
    /// Patterns removed after inheritance and assignments, before normalization.
    pub drop: Vec<String>,
    /// Explicit assignments; runtime injection variables are rejected.
    pub set: BTreeMap<String, String>,
}

/// Opt-in capabilities beyond the filesystem and network baseline.
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Runtime {
    /// An explicit capability bundle, required for ordinary closed-mode tools.
    pub basic: bool,
    /// Enable TMPDIR/TMP/TEMP and the corresponding filesystem grant.
    pub temporary_directory: bool,
    /// "auto", "private", "system", or an explicit expandable directory path.
    pub temp_dir: String,
    /// Permit desktop/service Unix IPC independently of TCP/UDP networking.
    pub service_ipc: bool,
    /// Permit macOS security/keychain services; disabling can break native TLS.
    pub keychain: bool,
    /// Permit reading and changing the desktop clipboard. When omitted, it is open
    /// only in open mode with service IPC. See `Policy::clipboard`.
    pub clipboard: Option<bool>,
}

impl Default for Runtime {
    /// Preserve custom-profile IPC behavior; scratch is disabled unless requested.
    fn default() -> Self {
        Self {
            basic: false,
            temporary_directory: false,
            temp_dir: "auto".into(),
            service_ipc: true,
            keychain: true,
            clipboard: None,
        }
    }
}

/// Validate one source, then retain only its explicit TOML fields for merging.
fn document(source: &str) -> Result<toml::Value> {
    // Validate each file before merging so an overridden bad field cannot hide.
    let profile: Profile = toml::from_str(source).map_err(|error: toml::de::Error| {
        let line = source[..error.span().map_or(0, |s| s.start)]
            .bytes()
            .filter(|b| *b == b'\n')
            .count()
            + 1;
        anyhow::anyhow!("invalid profile TOML at line {line}: {}", error.message())
    })?;
    if profile.version != 1 {
        bail!(
            "unsupported profile version {}; expected 1",
            profile.version
        );
    }
    if let Some(parent) = &profile.extends {
        validate_name(parent).context("invalid extends profile name")?;
    }
    Ok(toml::from_str(source)?)
}

/// Parse a standalone profile; inheritance requires a directory-aware loader.
pub fn parse(source: &str) -> Result<Profile> {
    let value = document(source)?;
    if value.get("extends").is_some() {
        bail!("extends requires a configuration directory; use config::load");
    }
    Ok(value.try_into()?)
}

/// Restrict names to simple file stems so lookup cannot traverse directories.
pub fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        bail!("profile names must contain 1–64 ASCII letters, digits, '-' or '_'");
    }
    Ok(())
}

/// A resolved profile and every file contributing to it, root first.
#[derive(Debug)]
pub struct LoadedProfile {
    /// Effective fields after inheritance and schema defaults.
    pub profile: Profile,
    /// Base-to-child paths, including the expected path of an embedded fallback.
    pub sources: Vec<PathBuf>,
    /// Base-to-child names for explaining the effective configuration.
    pub chain: Vec<String>,
    /// Validated source documents, retained for exact field/item provenance.
    pub documents: Vec<SourceDocument>,
    /// Opened source identities retained until launch completes or exec replaces us.
    pub identities: Vec<crate::trust::Source>,
    /// Permission relaxation applies only to explicitly opted-in shared profiles.
    pub allow_shared: bool,
    /// Configuration root, including when every selected source is embedded.
    pub directory: PathBuf,
    /// Explain the CLI/local/global precedence decision.
    pub selection_reason: String,
    /// Absence used for automatic selection must remain true until exec.
    pub absent_local: Option<PathBuf>,
}

/// One validated input before defaults or inheritance are applied.
#[derive(Debug)]
pub struct SourceDocument {
    /// Profile name used in origin labels.
    pub name: String,
    /// Whether the document came from the embedded fallback.
    pub embedded: bool,
    /// Explicit TOML fields only; assignment values must never be printed.
    pub fields: toml::Value,
}

impl SourceDocument {
    /// Profile name as shown in origins, marking embedded fallbacks.
    pub fn label(&self) -> String {
        format!(
            "{}{}",
            self.name,
            if self.embedded { " (embedded)" } else { "" }
        )
    }
}

impl LoadedProfile {
    /// Resolve permissions and deny every source file, including symlink targets.
    pub fn policy(&self, paths: &crate::policy::ContextPaths) -> Result<crate::policy::Policy> {
        let mut layers = Vec::new();
        for document in &self.documents {
            // Each document already passed schema validation when it was read.
            let own: Profile = document.fields.clone().try_into()?;
            let sets = |table: &str, key: &str| {
                let table = document.fields.get(table);
                table.is_some_and(|t| t.get(key).is_some())
            };
            layers.push(crate::policy::Layer {
                origin: document.label(),
                filesystem: own.filesystem,
                sets_network: own.network.is_some(),
                sets_service_ipc: sets("runtime", "service_ipc"),
                sets_clipboard: sets("runtime", "clipboard"),
            });
        }
        let credentials = self.origin("filesystem.protect_credentials", None);
        let scratch = self.origin("runtime.temporary_directory", None);
        let mut policy = crate::policy::Policy::resolve_layers(
            &self.profile,
            &layers,
            (&credentials, &scratch),
            paths,
        )?;
        self.revalidate()?;
        let targets = self.identities.iter().map(|identity| &identity.target);
        for source in targets.chain(&self.sources) {
            policy.protect(source)?;
        }
        policy.validate_private_directories(paths)?;
        #[cfg(target_os = "linux")]
        policy.ignore_missing_denies()?;
        Ok(policy)
    }

    /// Detect replaced, edited, or newly-created source files before launch.
    pub fn revalidate(&self) -> Result<()> {
        crate::trust::directory(&self.directory, self.allow_shared)?;
        if let Some(path) = &self.absent_local {
            if fs::symlink_metadata(path).is_ok() {
                bail!("local profile appeared after selection: {}", path.display());
            }
        }
        for identity in &self.identities {
            identity.revalidate()?;
        }
        for (path, document) in self.sources.iter().zip(&self.documents) {
            if document.embedded && fs::symlink_metadata(path).is_ok() {
                bail!(
                    "profile appeared after embedded fallback was loaded: {}",
                    path.display()
                );
            }
        }
        Ok(())
    }

    /// Show the selected on-disk source or the platform-specific embedded fallback.
    pub fn selection(&self) -> String {
        let path = self.sources.last().unwrap();
        let embedded = self.documents.last().unwrap().embedded;
        format!(
            "{}{}",
            path.display(),
            if embedded { " (embedded fallback)" } else { "" }
        )
    }

    /// Identify the last scalar override or the first introduction of a list item.
    pub fn origin(&self, field: &str, item: Option<&str>) -> String {
        let mut found = None;
        for document in &self.documents {
            let value = field
                .split('.')
                .try_fold(&document.fields, |v, key| v.get(key));
            let matches = match (value, item) {
                (Some(toml::Value::Array(items)), Some(item)) => {
                    items.iter().any(|v| v.as_str() == Some(item))
                }
                (Some(_), None) => true,
                _ => false,
            };
            if matches {
                found = Some(document.label());
                if item.is_some() {
                    break;
                }
            }
        }
        found.unwrap_or_else(|| {
            if matches!(field, "network" | "environment.inherit") {
                format!("mode-dependent default ({})", self.origin("mode", None))
            } else {
                "schema default".into()
            }
        })
    }
}

/// Load effective settings when the caller does not need dependency metadata.
pub fn load(directory: &Path, name: &str) -> Result<Profile> {
    Ok(load_resolved(directory, name)?.profile)
}

/// Resolve a named profile with secure ownership and mode checks.
pub fn load_resolved(directory: &Path, name: &str) -> Result<LoadedProfile> {
    load_selected(directory, None, Some(name), false)
}

/// Select an explicit global name, otherwise CWD/.lilbox/profile.toml when present.
/// A local profile's parents are always named profiles in the global config root.
pub fn load_selected(
    directory: &Path,
    cwd: Option<&Path>,
    name: Option<&str>,
    allow_shared: bool,
) -> Result<LoadedProfile> {
    crate::trust::directory(directory, allow_shared)?;
    let local = cwd.map(|p| p.join(".lilbox/profile.toml"));
    let selected = if name.is_none() {
        match local.clone() {
            Some(path) => match fs::symlink_metadata(&path) {
                Ok(_) => Some(path),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error).context("cannot inspect local profile"),
            },
            None => None,
        }
    } else {
        None
    };
    let selection_reason = if let Some(name) = name {
        format!(
            "explicit -p {name} selects a global profile; CWD/.lilbox/profile.toml is not considered"
        )
    } else if selected.is_some() {
        "no -p supplied; CWD/.lilbox/profile.toml takes precedence over global default".into()
    } else {
        "no -p supplied and no CWD/.lilbox/profile.toml; using global default (embedded if absent)"
            .into()
    };
    let absent_local = if name.is_none() && selected.is_none() {
        local
    } else {
        None
    };
    let mut resolver = Resolver {
        directory,
        allow_shared,
        visiting: Vec::new(),
        sources: Vec::new(),
        chain: Vec::new(),
        documents: Vec::new(),
        identities: Vec::new(),
    };
    let value = if let Some(path) = selected {
        resolver.resolve("local", path, false)?
    } else {
        let name = name.unwrap_or("default");
        validate_name(name)?;
        resolver.resolve(name, directory.join(format!("{name}.toml")), true)?
    };
    Ok(LoadedProfile {
        profile: value.try_into()?,
        sources: resolver.sources,
        chain: resolver.chain,
        documents: resolver.documents,
        identities: resolver.identities,
        allow_shared,
        directory: directory.into(),
        absent_local,
        selection_reason,
    })
}

/// Mutable state for bounded inheritance resolution, with descriptor-backed sources.
struct Resolver<'a> {
    directory: &'a Path,
    allow_shared: bool,
    visiting: Vec<PathBuf>,
    sources: Vec<PathBuf>,
    chain: Vec<String>,
    documents: Vec<SourceDocument>,
    identities: Vec<crate::trust::Source>,
}

impl Resolver<'_> {
    /// Read once and merge parents first. Only genuinely absent shipped names fall back.
    fn resolve(&mut self, name: &str, path: PathBuf, fallback: bool) -> Result<toml::Value> {
        if self.visiting.len() >= 64 {
            bail!("inheritance exceeds 64 profiles at {name}");
        }
        let (source, embedded, identity) =
            match crate::trust::Source::read(&path, self.allow_shared) {
                Ok((identity, source)) => {
                    let target = identity.target.clone();
                    self.identities.push(identity);
                    (source, false, target)
                }
                Err(error)
                    if fallback
                        && error
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                        && fs::symlink_metadata(&path).is_err()
                        && embedded_profile(name).is_some() =>
                {
                    let source = embedded_profile(name).unwrap();
                    (source.to_owned(), true, path.clone())
                }
                Err(error) => {
                    let hint = if fallback
                        && error
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                        && fs::symlink_metadata(&path).is_err()
                    {
                        crate::profiles::suggestion(self.directory, name)
                    } else {
                        String::new()
                    };
                    return Err(error)
                        .with_context(|| format!("cannot read profile {}{hint}", path.display()));
                }
            };
        if self.visiting.contains(&identity) {
            let mut names: Vec<_> = self
                .visiting
                .iter()
                .map(|p| {
                    p.file_stem()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            names.push(name.into());
            bail!(
                "inheritance cycle: {} (repeated profile or file target)",
                names.join(" -> ")
            );
        }
        let mut child = document(&source).with_context(|| format!("profile {}", path.display()))?;
        let fields = child.clone();
        let parent = child.as_table_mut().unwrap().remove("extends");
        self.visiting.push(identity);
        let mut base = if let Some(parent) = parent {
            let parent = parent.as_str().unwrap();
            self.resolve(parent, self.directory.join(format!("{parent}.toml")), true)
                .with_context(|| format!("profile {name} extends {parent}"))?
        } else {
            toml::Value::Table(Default::default())
        };
        merge(&mut base, child);
        self.visiting.pop();
        self.documents.push(SourceDocument {
            name: name.into(),
            embedded,
            fields,
        });
        self.sources.push(path);
        self.chain.push(name.into());
        Ok(base)
    }
}

/// Merge tables by key, append unique list entries, and replace scalar values.
/// Empty child lists preserve inherited entries; explicit false replaces true.
fn merge(base: &mut toml::Value, child: toml::Value) {
    match (base, child) {
        (toml::Value::Table(base), toml::Value::Table(child)) => {
            for (key, value) in child {
                if let Some(previous) = base.get_mut(&key) {
                    merge(previous, value);
                } else {
                    let mut entry = match &value {
                        toml::Value::Table(_) => toml::Value::Table(Default::default()),
                        toml::Value::Array(_) => toml::Value::Array(Vec::new()),
                        _ => value.clone(),
                    };
                    merge(&mut entry, value);
                    base.insert(key, entry);
                }
            }
        }
        (toml::Value::Array(base), toml::Value::Array(child)) => {
            for item in child {
                if !base.contains(&item) {
                    base.push(item);
                }
            }
        }
        (base, child) => *base = child,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reject misspellings and unsupported schemas while accepting both shipped profiles.
    #[test]
    fn strict_schema_and_versions() {
        for text in [
            "mode = 'open'",
            "version = 2",
            "version = 1\nnetwrok = 'allow'",
            "version = 1\nnetwork = 'proxy'",
            "version = 1\n[filesystem]\nallow = ['/']",
        ] {
            assert!(parse(text).is_err(), "accepted {text}");
        }
        parse(PERMISSIVE_PROFILE).unwrap();
        parse(ISOLATED_PROFILE).unwrap();
    }

    /// Built-in fallbacks require absence; invalid installed files must fail.
    #[test]
    fn selection_and_invalid_files() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(load(root.path(), "default").unwrap().mode, Mode::Closed);
        assert!(load(root.path(), "missing").is_err());
        for name in ["../secret", "/etc/passwd", ".", "a.b", ""] {
            assert!(load(root.path(), name).is_err());
        }
        fs::write(root.path().join("default.toml"), "custom").unwrap();
        assert_eq!(
            fs::read_to_string(root.path().join("default.toml")).unwrap(),
            "custom"
        );
        assert!(load(root.path(), "default").is_err());
    }
}

#[cfg(test)]
mod inheritance_tests {
    use super::*;

    /// Write one named profile inside the disposable configuration directory.
    fn put(root: &Path, name: &str, text: &str) {
        fs::write(root.join(format!("{name}.toml")), text).unwrap();
    }

    /// Distinguish omission from explicit false and retain additive lists across three levels.
    #[test]
    fn merge_preserves_omissions_false_values_lists_and_map_keys() {
        let root = tempfile::tempdir().unwrap();
        put(
            root.path(),
            "base",
            "version=1\nmode='closed'\nnetwork='deny'\n[filesystem]\nallow_read=['/usr', '/usr']\ndeny=['~/private']\n[environment]\ninherit=false\nkeep=['TERM']\ndrop=['SECRET*']\nset={EDITOR='vi', FLAG='base'}\n[runtime]\nbasic=true\ntemporary_directory=true",
        );
        put(
            root.path(),
            "middle",
            "version=1\nextends='base'\n[filesystem]\nallow_read=['/usr','/bin']\n[environment]\nkeep=['LANG']\nset={FLAG='child'}",
        );
        put(
            root.path(),
            "child",
            "version=1\nextends='middle'\nnetwork='allow'\n[filesystem]\nprotect_credentials=false\ndeny=[]\n[environment]\nkeep=[]\n[runtime]\ntemporary_directory=false",
        );
        let loaded = load_resolved(root.path(), "child").unwrap();
        assert_eq!(loaded.chain, ["base", "middle", "child"]);
        assert_eq!(loaded.sources.len(), 3);
        assert_eq!(loaded.origin("filesystem.allow_read", Some("/usr")), "base");
        assert_eq!(
            loaded.origin("filesystem.allow_read", Some("/bin")),
            "middle"
        );
        assert_eq!(loaded.origin("runtime.temporary_directory", None), "child");
        assert_eq!(loaded.origin("runtime.basic", None), "base");
        assert_eq!(loaded.origin("environment.set.FLAG", None), "middle");
        let p = loaded.profile;
        assert_eq!(p.mode, Mode::Closed);
        assert_eq!(p.network, Some(Network::Allow));
        assert_eq!(p.environment.inherit, Some(false));
        assert_eq!(p.filesystem.allow_read, ["/usr", "/bin"]);
        assert_eq!(p.filesystem.deny, ["~/private"]);
        assert_eq!(p.environment.keep, ["TERM", "LANG"]);
        assert_eq!(p.environment.drop, ["SECRET*"]);
        assert_eq!(p.environment.set["FLAG"], "child");
        assert_eq!(p.environment.set["EDITOR"], "vi");
        assert!(!p.filesystem.protect_credentials);
        assert!(p.runtime.basic && !p.runtime.temporary_directory);
        assert!(p.extends.is_none());
    }

    /// Mode-dependent defaults must not erase explicit settings inherited from default.
    #[test]
    fn defaults_apply_after_merge_and_default_fallback_is_inherited() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "base", "version=1");
        put(
            root.path(),
            "child",
            "version=1\nextends='base'\nmode='closed'",
        );
        let p = load(root.path(), "child").unwrap();
        assert_eq!(p.mode, Mode::Closed);
        assert_eq!(p.network, None);
        assert_eq!(p.environment.inherit, None);
        put(
            root.path(),
            "child",
            "version=1\nextends='default'\nmode='closed'",
        );
        let p = load(root.path(), "child").unwrap();
        assert_eq!(p.network, Some(Network::Allow));
        assert_eq!(p.environment.inherit, Some(false));
        assert!(p.runtime.temporary_directory);
        put(root.path(), "default", "version=1\nnetwork='deny'");
        assert_eq!(
            load(root.path(), "child").unwrap().network,
            Some(Network::Deny)
        );
    }

    /// Expose dependency failures and reject invalid parents even if a child overrides them.
    #[test]
    fn dependency_errors_identify_the_chain_and_reject_ambiguous_parents() {
        let root = tempfile::tempdir().unwrap();
        put(root.path(), "a", "version=1\nextends='b'");
        let error = format!("{:#}", load(root.path(), "a").unwrap_err());
        assert!(error.contains("a extends b") && error.contains("b.toml"));
        put(root.path(), "b", "version=1\nextends='a'");
        assert!(format!("{:#}", load(root.path(), "a").unwrap_err()).contains("a -> b -> a"));
        put(root.path(), "b", "version=1\nextends='b'");
        assert!(format!("{:#}", load(root.path(), "a").unwrap_err()).contains("a -> b -> b"));
        for invalid in [
            "version=2",
            "version=1\nnetwork='proxy'",
            "version=1\nextends='../outside'",
            "version=1\nextends=['a','b']",
            "version=1\n[filesystem]\nallow_raed=[]",
        ] {
            put(root.path(), "b", invalid);
            assert!(load(root.path(), "a").is_err(), "{invalid}");
        }
        assert!(parse("version=1\nextends='default'").is_err());
    }

    /// Allow exactly 64 profiles, then reject the next recursive dependency.
    #[test]
    fn bounded_depth() {
        let root = tempfile::tempdir().unwrap();
        for i in 0..64 {
            let text = if i == 63 {
                "version=1".into()
            } else {
                format!("version=1\nextends='p{}'", i + 1)
            };
            put(root.path(), &format!("p{i}"), &text);
        }
        assert_eq!(load_resolved(root.path(), "p0").unwrap().chain.len(), 64);
        put(root.path(), "extra", "version=1\nextends='p0'");
        assert!(format!("{:#}", load(root.path(), "extra").unwrap_err()).contains("exceeds 64"));
    }

    /// Resolve file identity for cycles and protect parent files outside the config tree.
    #[cfg(unix)]
    #[test]
    fn symlink_cycles_dangling_parents_and_dependency_protection() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("config");
        fs::create_dir(&config).unwrap();
        put(&config, "a", "version=1\nextends='alias'");
        symlink(config.join("a.toml"), config.join("alias.toml")).unwrap();
        assert!(format!("{:#}", load(&config, "a").unwrap_err()).contains("cycle"));
        symlink(root.path().join("missing"), config.join("default.toml")).unwrap();
        assert!(load(&config, "default").is_err());
        put(root.path(), "outside", "version=1");
        symlink(root.path().join("outside.toml"), config.join("parent.toml")).unwrap();
        put(&config, "child", "version=1\nextends='parent'");
        let loaded = load_resolved(&config, "child").unwrap();
        let paths = crate::policy::ContextPaths {
            home: root.path().into(),
            cwd: root.path().into(),
            temporary: root.path().join("tmp"),
            config,
        };
        let policy = loaded.policy(&paths).unwrap();
        assert!(
            policy
                .paths(crate::rules::Effect::Deny)
                .contains(&fs::canonicalize(root.path().join("outside.toml")).unwrap())
        );
    }
}
