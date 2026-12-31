//! Filesystem rule precedence, independent of configuration syntax and OS backend.
//!
//! Tightening is free; loosening needs an override. An override beats a deny only
//! when it is at least as specific AND comes from the same profile or a later one.
//! Every other deny beats every grant. Both backends enforce `Policy::regions`, and
//! inspection uses `Policy::verdict`, so explanations cannot drift from enforcement.

use crate::{
    config::{Mode, Network},
    policy::Policy,
};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

/// Layer of built-in rules, which precede every profile in the chain.
pub const BUILT_IN_LAYER: usize = 0;

/// One kind of access that a grant can give.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Read files, list directories, and map executables.
    Read,
    /// Modify; includes everything `Read` gives.
    Write,
    /// Connect to a Unix socket; on macOS this does not include reading files.
    Socket,
}

/// What a rule does to its subtree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Block every kind of access.
    Deny,
    /// Ordinary grant; any matching deny beats it.
    Allow(Access),
    /// Grant that can also beat denies, subject to `Rule::beats`.
    Override(Access),
}

/// One resolved path rule with enough provenance to explain it.
#[derive(Clone, Debug)]
pub struct Rule {
    /// Whether the rule blocks, grants, or overrides.
    pub effect: Effect,
    /// Expanded path as spelled in the configuration, before following symlinks.
    pub written: PathBuf,
    /// The same path with existing symlinks resolved; this is what kernels check.
    pub resolved: PathBuf,
    /// Position in the inheritance chain: 0 is built in, 1 is the root profile.
    pub layer: usize,
    /// lilbox's own configuration protection, which nothing can override.
    pub locked: bool,
    /// Configuration key responsible for the rule, such as `filesystem.deny`.
    pub field: &'static str,
    /// Source profile label, or a description of the built-in source.
    pub origin: String,
}

/// Compare paths as the platform's usual filesystem does. Existing paths already
/// carry their real case; this matters for paths that do not exist yet, where
/// `~/Vault` and `~/vault` would later name the same directory on macOS.
fn folded(path: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        path.to_string_lossy().to_lowercase().into()
    } else {
        path.to_path_buf()
    }
}

impl Rule {
    /// Whether any spelling of a queried path lies at or below this rule.
    pub fn matches(&self, aliases: &BTreeSet<PathBuf>) -> bool {
        // Only denies ignore case: matching too much there is the safe direction.
        let deny = self.effect == Effect::Deny;
        aliases.iter().any(|path| {
            self.paths()
                .iter()
                .any(|own| path.starts_with(own) || (deny && folded(path).starts_with(folded(own))))
        })
    }

    /// Both spellings of this rule's path.
    pub fn paths(&self) -> [&PathBuf; 2] {
        [&self.written, &self.resolved]
    }

    /// Whether this grant gives the requested access where it applies.
    fn gives(&self, access: Access) -> bool {
        match self.effect {
            Effect::Deny => false,
            Effect::Allow(given) | Effect::Override(given) => {
                given == access || (given == Access::Write && access == Access::Read)
            }
        }
    }

    /// Decide one grant/deny conflict: narrower-or-equal AND same-or-later wins.
    ///
    /// A symlink must not have redirected the override; see `stays_inside`.
    pub fn beats(&self, deny: &Rule) -> bool {
        matches!(self.effect, Effect::Override(_))
            && !deny.locked
            && self.stays_inside(deny)
            && self.layer >= deny.layer
            // An exact tie in one profile is contradictory; stay restrictive.
            && !(self.layer == deny.layer && self.resolved == deny.resolved)
    }

    /// Whether this path names the same place below the deny before and after
    /// following symlinks. The denied path itself may be a link, but nothing below
    /// it: a sandboxed program that may write there could otherwise replace the
    /// reopened path with a link, and have the next launch expose the link's target,
    /// whether that is elsewhere or a neighbor such as a private key.
    fn stays_inside(&self, deny: &Rule) -> bool {
        self.written
            .strip_prefix(&deny.written)
            .is_ok_and(|below| folded(&self.resolved) == folded(&deny.resolved.join(below)))
    }

    /// Whether a symlink redirects this override below a denied path it is written in.
    /// Such an override is inert: it neither reopens nor grants its target.
    pub fn escapes(&self, rules: &[Rule]) -> bool {
        matches!(self.effect, Effect::Override(_))
            && rules.iter().any(|deny| {
                deny.effect == Effect::Deny
                    && self.written.starts_with(&deny.written)
                    && !self.stays_inside(deny)
            })
    }
}

/// The outcome of a query and the rule that decided it.
#[derive(Debug)]
pub struct Verdict<'a> {
    /// Whether the policy permits the access.
    pub allowed: bool,
    /// Deciding rule; None means the mode, network, or IPC baseline decided.
    pub rule: Option<&'a Rule>,
}

/// Effective access at one rule path. It holds for the whole subtree until a
/// deeper region appears, because no other rule starts in between.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    /// Root of the subtree.
    pub path: PathBuf,
    /// Some deny covers this path, even if an override then reopened it.
    pub denied: bool,
    /// Files may be read.
    pub read: bool,
    /// Files may be modified.
    pub write: bool,
    /// An override explicitly permits connecting to sockets here.
    pub socket: bool,
}

impl Policy {
    /// All deny rules, including locked configuration protection.
    pub fn denies(&self) -> impl Iterator<Item = &Rule> {
        self.rules.iter().filter(|r| r.effect == Effect::Deny)
    }

    /// All override rules, whether or not they win anywhere.
    pub fn overrides(&self) -> impl Iterator<Item = &Rule> {
        self.rules
            .iter()
            .filter(|r| matches!(r.effect, Effect::Override(_)))
    }

    /// Both spellings of every rule with this effect, sorted and deduplicated.
    pub fn paths(&self, effect: Effect) -> BTreeSet<PathBuf> {
        self.rules
            .iter()
            .filter(|r| r.effect == effect)
            .flat_map(|r| r.paths().map(Clone::clone))
            .collect()
    }

    /// Evaluate one access for a path given as all of its known spellings.
    pub fn verdict(&self, aliases: &BTreeSet<PathBuf>, access: Access) -> Verdict<'_> {
        let denies: Vec<_> = self.denies().filter(|r| r.matches(aliases)).collect();
        // A tmpfs shadows ordinary grants on its host ancestors. At a selected
        // entry the bind determines the maximum access, even under an open root.
        let private = aliases
            .iter()
            .find_map(|p| self.view(p).map(|v| (v, v.entry(p))));
        // Specificity is only for explanation: any one winning grant is enough.
        let depth = |r: &&Rule| (r.resolved.components().count(), r.layer);
        let grant = self
            .rules
            .iter()
            .filter(|r| r.gives(access) && r.matches(aliases))
            .filter(|r| {
                private.is_none_or(|(_, entry)| {
                    entry.is_some_and(|(path, mode)| {
                        r.resolved.starts_with(path)
                            && (access != Access::Write || *mode == Access::Write)
                    })
                })
            })
            .filter(|r| denies.iter().all(|deny| r.beats(deny)))
            .filter(|r| !r.escapes(&self.rules))
            .filter(|r| access != Access::Socket || self.socket_override_applies(r))
            .max_by_key(depth);
        if self.network == Network::Deny && access == Access::Socket {
            return Verdict {
                allowed: false,
                rule: None,
            };
        }
        if grant.is_some() {
            return Verdict {
                allowed: true,
                rule: grant,
            };
        }
        if !denies.is_empty() {
            // Name a deny that no matching override could beat, if there is one.
            let unbeaten = denies.iter().copied().filter(|deny| {
                !self
                    .rules
                    .iter()
                    .any(|r| r.gives(access) && r.matches(aliases) && r.beats(deny))
            });
            return Verdict {
                allowed: false,
                rule: unbeaten
                    .max_by_key(depth)
                    .or_else(|| denies.iter().copied().max_by_key(depth)),
            };
        }
        if let Some((view, entry)) = private {
            let local = entry.is_none() && access != Access::Socket;
            return Verdict {
                allowed: local || (entry.is_some() && access == Access::Socket && self.service_ipc),
                rule: local.then_some(&view.root),
            };
        }
        Verdict {
            allowed: match access {
                Access::Socket => self.service_ipc,
                _ => self.mode == Mode::Open,
            },
            rule: None,
        }
    }

    /// A later profile's `service_ipc = false` closes sockets that a parent opened.
    pub fn socket_override_applies(&self, rule: &Rule) -> bool {
        self.network == Network::Allow && (self.service_ipc || rule.layer >= self.service_ipc_layer)
    }

    /// Whether some sockets are open although service IPC is off.
    pub fn opens_selected_sockets(&self) -> bool {
        !self.service_ipc
            && self.overrides().any(|rule| {
                rule.effect == Effect::Override(Access::Socket)
                    && !rule.escapes(&self.rules)
                    && self.socket_override_applies(rule)
            })
    }

    /// Compile rules to parent-first regions for enforcement. A backend that
    /// applies them in order, later regions replacing earlier ones, is exact.
    pub fn regions(&self) -> Vec<Region> {
        let mut paths: Vec<PathBuf> = self
            .rules
            .iter()
            .filter(|r| !r.escapes(&self.rules))
            .flat_map(|r| r.paths().map(Clone::clone))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        paths.sort_by_key(|p| p.components().count());
        paths.into_iter().map(|path| self.region(&path)).collect()
    }

    /// Effective access at one already-resolved path.
    pub fn region(&self, path: &Path) -> Region {
        let aliases = BTreeSet::from([path.to_path_buf()]);
        let socket = self.verdict(&aliases, Access::Socket);
        Region {
            path: path.to_path_buf(),
            denied: self.denies().any(|r| r.matches(&aliases)),
            read: self.verdict(&aliases, Access::Read).allowed,
            write: self.verdict(&aliases, Access::Write).allowed,
            socket: socket.allowed && socket.rule.is_some(),
        }
    }
}

/// Reject an override that cannot do what it says. `denies` must also contain the
/// credential inventory when it is disabled, so that a child turning protection
/// off does not invalidate the overrides it inherits.
pub fn validate_override(rule: &Rule, denies: &[Rule], service_ipc: bool) -> Result<(), String> {
    let (field, path) = (rule.field, rule.written.display());
    let containing: Vec<_> = denies
        .iter()
        .filter(|d| rule.written.starts_with(&d.written))
        .collect();
    if containing.iter().any(|d| d.locked) {
        return Err(format!(
            "{field} {path}: lilbox configuration is always denied and cannot be overridden"
        ));
    }
    if let Some(deny) = containing
        .iter()
        .find(|d| d.layer == rule.layer && d.written == rule.written)
    {
        return Err(format!(
            "{field} {path}: profile {} both denies and overrides this path; remove one",
            deny.origin
        ));
    }
    if !containing.is_empty() {
        return Ok(());
    }
    // With service IPC off, every socket is denied, so any socket path qualifies.
    if rule.effect == Effect::Override(Access::Socket) && !service_ipc {
        return Ok(());
    }
    if let Some(deny) = denies.iter().find(|d| d.written.starts_with(&rule.written)) {
        return Err(format!(
            "{field} {path}: broader than denied path {}; name the denied path or something below it",
            deny.written.display()
        ));
    }
    if let Some(deny) = denies
        .iter()
        .find(|d| rule.resolved.starts_with(&d.resolved))
    {
        return Err(format!(
            "{field} {path}: reaches denied path {} only through a symlink; write the path inside {}",
            deny.resolved.display(),
            deny.written.display()
        ));
    }
    Err(format!(
        "{field} {path}: no deny covers this path, so there is nothing to override; {}",
        if rule.effect == Effect::Override(Access::Socket) {
            "remove it (sockets outside denied paths are already reachable)"
        } else {
            "use the ordinary filesystem allow list"
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config,
        policy::{ContextPaths, Policy},
    };

    /// Resolve a chain of profile bodies, root first, against a disposable home.
    fn resolve(home: &Path, bodies: &[&str]) -> anyhow::Result<Policy> {
        let directory = home.join("config");
        std::fs::create_dir_all(&directory)?;
        for (index, body) in bodies.iter().enumerate() {
            let parent = if index == 0 {
                String::new()
            } else {
                format!("extends = 'p{}'\n", index - 1)
            };
            std::fs::write(
                directory.join(format!("p{index}.toml")),
                format!("version = 1\n{parent}{body}"),
            )?;
        }
        let paths = ContextPaths {
            home: home.into(),
            cwd: home.join("work"),
            config: directory.clone(),
            temporary: home.join("scratch"),
        };
        config::load_resolved(&directory, &format!("p{}", bodies.len() - 1))?.policy(&paths)
    }

    /// Query one home-relative path.
    fn allows(policy: &Policy, home: &Path, path: &str, access: Access) -> bool {
        policy
            .verdict(&BTreeSet::from([home.join(path)]), access)
            .allowed
    }

    /// The clipboard follows the same layering as sockets, and stays closed by default
    /// wherever services are restricted.
    #[test]
    fn a_later_service_restriction_closes_the_clipboard() {
        let root = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(root.path()).unwrap();
        let open = "[runtime]\nclipboard = true";
        let quiet = "[runtime]\nservice_ipc = false";
        for (bodies, expected) in [
            (&["mode = \"open\""][..], true),
            (&["mode = \"closed\""], false),
            (&["mode = \"open\"", quiet], false),
            (&["mode = \"open\"", "[runtime]\nclipboard = false"], false),
            (&["mode = \"closed\"", quiet, open], true),
            (&["mode = \"open\"", open, quiet], false),
            (
                &[
                    "mode = \"open\"",
                    "[runtime]\nservice_ipc = false\nclipboard = true",
                ],
                true,
            ),
        ] {
            let policy = resolve(&home, bodies).unwrap();
            assert_eq!(policy.clipboard, expected, "{bodies:?}");
        }
    }

    /// Both conditions are required: as specific, and from the same or a later profile.
    #[test]
    fn overrides_need_specificity_and_layer() {
        let root = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(root.path()).unwrap();
        // Absent denies are ignored on Linux, so create the denied directories.
        for path in [".ssh", "x/y", "x/z"] {
            std::fs::create_dir_all(home.join(path)).unwrap();
        }
        let read = |bodies: &[&str], path: &str| {
            allows(&resolve(&home, bodies).unwrap(), &home, path, Access::Read)
        };
        let reopen = "[filesystem.override]\nallow_read = ['~/.ssh/known_hosts']";
        assert!(read(&["", reopen], ".ssh/known_hosts"));
        assert!(!read(&["", reopen], ".ssh/id_ed25519"));
        // A plain allow never beats a deny, however specific or late.
        let plain = "[filesystem]\nallow_read = ['~/.ssh/known_hosts']";
        assert!(!read(&["", plain], ".ssh/known_hosts"));
        // A later deny wins, even when it is broader.
        let deny = "[filesystem]\ndeny = ['~/.ssh']";
        assert!(!read(&["", reopen, deny], ".ssh/known_hosts"));
        // Within one profile, the narrower override wins and siblings stay denied.
        let both = "[filesystem]\ndeny = ['~/x']\n[filesystem.override]\nallow_read = ['~/x/y']";
        assert!(read(&[both], "x/y") && !read(&[both], "x/z"));
        // A child can reopen exactly the path that its parent denies.
        assert!(read(
            &[
                "[filesystem]\ndeny = ['~/x']",
                "[filesystem.override]\nallow_read = ['~/x']"
            ],
            "x/z"
        ));
        // Reading is not writing or connecting.
        let policy = resolve(&home, &["", reopen]).unwrap();
        assert!(!allows(&policy, &home, ".ssh/known_hosts", Access::Write));
        assert!(!allows(&policy, &home, ".ssh/known_hosts", Access::Socket));
    }

    /// Turning IPC or networking off later is tightening, so it needs no keyword.
    #[test]
    fn later_ipc_and_network_restrictions_beat_socket_overrides() {
        let root = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(root.path()).unwrap();
        std::fs::create_dir_all(home.join(".docker/run")).unwrap();
        let open = "[filesystem.override]\nallow_sockets = ['~/.docker/run']";
        let socket = |bodies: &[&str]| {
            let policy = resolve(&home, bodies).unwrap();
            allows(&policy, &home, ".docker/run/docker.sock", Access::Socket)
        };
        assert!(socket(&[open]));
        assert!(socket(&["[runtime]\nservice_ipc = false", open]));
        assert!(!socket(&[open, "[runtime]\nservice_ipc = false"]));
        assert!(!socket(&[open, "network = 'deny'"]));
        let error = resolve(&home, &["network = 'deny'", open]).unwrap_err();
        assert!(format!("{error:#}").contains("blocks all sockets"));
    }

    /// Overrides that cannot work are errors with a specific repair.
    #[test]
    fn useless_overrides_are_rejected() {
        let root = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(root.path()).unwrap();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(home.join("work")).unwrap();
        let error = |body: &str| format!("{:#}", resolve(&home, &[body]).unwrap_err());
        let reopen = |path: &str| error(&format!("[filesystem.override]\nallow_read = ['{path}']"));
        assert!(reopen("~/plain").contains("nothing to override"));
        assert!(reopen("~").contains("broader than denied path"));
        assert!(reopen("~/config").contains("cannot be overridden"));
        assert!(
            error("[filesystem]\ndeny = ['~/x']\n[filesystem.override]\nallow_read = ['~/x']")
                .contains("both denies and overrides")
        );
        std::os::unix::fs::symlink(home.join(".ssh"), home.join("link")).unwrap();
        assert!(reopen("~/link").contains("only through a symlink"));
        // Disabling protection must not break overrides inherited from a parent.
        resolve(
            &home,
            &[
                "[filesystem.override]\nallow_read = ['~/.ssh/config']",
                "[filesystem]\nprotect_credentials = false",
            ],
        )
        .unwrap();
    }
}
