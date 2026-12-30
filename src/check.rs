//! Read-only configuration analysis. Diagnostics describe effective precedence;
//! warnings never change the policy used by the launcher.
use crate::{
    backend, config,
    config::{Mode, Network},
    environment,
    inspect::{access_key, describe, override_path, toml_path},
    policy::{ContextPaths, Policy, resolve_path},
    rules::{Access, Effect, Rule},
};
use anyhow::{Context, Result};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

/// Diagnostic level; warnings affect the exit status only in strict mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    /// Explain effective settings or dependencies without flagging a problem.
    Info,
    /// Highlight surprising but valid precedence or host restrictions.
    Warning,
    /// Identify invalid configuration or an unavailable launch prerequisite.
    Error,
}

/// One diagnostic associated with a profile or directory, escaped when printed.
#[derive(Debug)]
pub struct Finding {
    /// Controls display and whether this finding fails a check.
    pub severity: Severity,
    /// Profile name, or a label for directory/platform-wide diagnostics.
    pub profile: String,
    /// Explanation without environment assignment values; escaped when printed.
    pub message: String,
}

/// Aggregated results so one invalid profile does not hide independent failures.
#[derive(Default, Debug)]
pub struct Report {
    /// Findings in deterministic discovery and analysis order.
    pub findings: Vec<Finding>,
    /// Number of selected/discovered profiles attempted, including invalid ones.
    pub profiles: usize,
}

impl Report {
    /// Add filename-only discovery without changing any effective policy.
    pub fn discover_secrets(&mut self, cwd: &Path) {
        self.add(Severity::Info, "project secrets", format!("filename-only scan; no contents read; skips {:?}, .lilbox/tmp, and symlink directories; candidates may be false positives", crate::discovery::SKIPPED_DIRECTORIES));
        let inventory = crate::discovery::scan(cwd);
        for path in inventory.candidates {
            self.add(
                Severity::Warning,
                "project secrets",
                format!(
                    "candidate: {}; review filesystem.deny (policy unchanged)",
                    path.display()
                ),
            );
        }
        for error in inventory.errors {
            self.add(Severity::Error, "project secrets", error);
        }
    }

    /// Append a finding while attaching the profile that produced it.
    fn add(&mut self, severity: Severity, profile: &str, message: impl Into<String>) {
        self.findings.push(Finding {
            severity,
            profile: profile.into(),
            message: message.into(),
        });
    }

    /// Count one severity for the summary and exit-status decision.
    pub fn count(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == severity)
            .count()
    }

    /// Fail for errors, and additionally for warnings when strict was requested.
    pub fn failed(&self, strict: bool) -> bool {
        self.count(Severity::Error) > 0 || (strict && self.count(Severity::Warning) > 0)
    }

    /// Print escaped diagnostics using the CLI's terminal-aware color preference.
    pub fn print(&self, color: bool) {
        println!("Configuration check (static analysis; no sandbox launched)");
        for finding in &self.findings {
            let (glyph, label, code) = match finding.severity {
                Severity::Info => ("✓", "info", "36"),
                Severity::Warning => ("⚠", "warning", "33"),
                Severity::Error => ("✗", "error", "31"),
            };
            let prefix = format!("{glyph} {label}");
            let prefix = if color {
                format!("\x1b[{code}m{prefix}\x1b[0m")
            } else {
                prefix
            };
            println!(
                "{prefix} [{}] {}",
                safe_text(&finding.profile),
                safe_text(&finding.message)
            );
        }
        println!(
            "{} profile(s), {} error(s), {} warning(s)",
            self.profiles,
            self.count(Severity::Error),
            self.count(Severity::Warning)
        );
    }
}

/// Escape controls in untrusted profile filenames and TOML diagnostic text.
fn safe_text(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

/// Check one inheritance chain or all discovered profiles without mutating files.
/// Rendering checks backend support, not actual kernel enforcement or connectivity.
pub fn analyze(paths: &ContextPaths, selected: Option<&str>) -> Result<Report> {
    analyze_with_options(paths, selected, false)
}

/// Include a project-local profile in discovery and carry explicit shared-policy consent.
pub fn analyze_with_options(
    paths: &ContextPaths,
    selected: Option<&str>,
    allow_shared: bool,
) -> Result<Report> {
    let mut report = Report::default();
    let mut names = BTreeSet::new();
    if let Some(name) = selected {
        names.insert(name.to_owned());
    } else {
        // Include the embedded fallback even when no configuration directory exists.
        names.extend(
            config::SHIPPED_PROFILES
                .iter()
                .map(|(name, _)| (*name).to_owned()),
        );
        if fs::symlink_metadata(paths.cwd.join(".lilbox/profile.toml")).is_ok() {
            names.insert(".lilbox/profile.toml".into());
        }
        match fs::read_dir(&paths.config) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry.context("cannot enumerate profile directory")?;
                    let path = entry.path();
                    if path.extension().is_some_and(|e| e == "toml") {
                        match path.file_stem().and_then(|s| s.to_str()) {
                            Some(name) => {
                                names.insert(name.to_owned());
                            }
                            None => report.add(
                                Severity::Error,
                                "directory",
                                "profile filename is not valid UTF-8",
                            ),
                        }
                    }
                }
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && fs::symlink_metadata(&paths.config).is_err() => {}
            Err(error) => return Err(error).context("cannot enumerate profile directory"),
        }
    }
    for name in names {
        report.profiles += 1;
        let loaded = match config::load_selected(
            &paths.config,
            Some(&paths.cwd),
            if name == ".lilbox/profile.toml" {
                None
            } else {
                Some(&name)
            },
            allow_shared,
        ) {
            Ok(loaded) => loaded,
            Err(error) => {
                report.add(Severity::Error, &name, format!("{error:#}"));
                continue;
            }
        };
        let mut selected_paths = paths.clone();
        let temporary_kind = match crate::temporary::select(&loaded.profile, &mut selected_paths) {
            Ok(kind) => kind,
            Err(error) => {
                report.add(Severity::Error, &name, format!("{error:#}"));
                continue;
            }
        };
        let paths = &selected_paths;
        report.add(
            Severity::Info,
            &name,
            format!(
                "extends: {}",
                loaded
                    .chain
                    .iter()
                    .rev()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" -> ")
            ),
        );
        if allow_shared {
            report.add(
                Severity::Warning,
                &name,
                "--allow-shared-profiles: ownership and writable-mode checks disabled",
            );
        }
        for source in &loaded.sources {
            let embedded = if !source.exists() {
                " (embedded fallback)"
            } else {
                ""
            };
            report.add(
                Severity::Info,
                &name,
                format!("source: {}{embedded}", source.display()),
            );
        }
        // Collect independent path and environment errors before attempting policy
        // resolution, which returns on its first error during an actual launch.
        let profile = &loaded.profile;
        let mut paths_valid = true;
        for (field, values, _) in profile.filesystem.rules() {
            for (index, value) in values.iter().enumerate() {
                if let Err(error) = resolve_path(value, paths) {
                    paths_valid = false;
                    report.add(
                        Severity::Error,
                        &name,
                        format!("{field}[{index}]: {error:#}"),
                    );
                }
            }
        }
        check_environment(&mut report, &name, profile);
        if !paths_valid {
            continue;
        }
        let policy = match loaded.policy(paths) {
            Ok(policy) => policy,
            Err(error) => {
                report.add(
                    Severity::Error,
                    &name,
                    format!("filesystem policy: {error:#}"),
                );
                continue;
            }
        };
        report.add(Severity::Info, &name, format!(
            "effective: mode={:?}, network={:?}, environment.inherit={}, protect_credentials={}, runtime.basic={}, temporary_directory={}",
            profile.mode, policy.network, profile.environment.inherit.unwrap_or(profile.mode == Mode::Open),
            profile.filesystem.protect_credentials, profile.runtime.basic, profile.runtime.temporary_directory));
        check_grants(&mut report, &name, &loaded, paths, &policy);
        check_overrides(&mut report, &name, &loaded, paths, &policy);
        check_launch_paths(&mut report, &name, profile, paths, &policy);
        if profile.mode == Mode::Open
            && policy.network == Network::Allow
            && profile.environment.inherit.unwrap_or(true)
        {
            report.add(Severity::Warning, &name, "mode=open, network=allow, environment.inherit=true: broad host filesystem, network and environment access");
        }
        if profile.mode == Mode::Closed {
            if !profile.runtime.basic {
                report.add(
                    Severity::Warning,
                    &name,
                    "runtime.basic=false in closed mode: ordinary programs cannot execute",
                );
            }
            if profile.environment.inherit == Some(true) {
                report.add(Severity::Warning, &name, "closed mode with environment.inherit=true: non-sensitive host variables are inherited; changing mode does not reset inherited settings");
            }
        }
        // Validate scratch ancestry/permissions without allocating storage.
        if let Err(error) = crate::temporary::validate(temporary_kind, paths) {
            report.add(
                Severity::Error,
                &name,
                format!("runtime.temporary_directory: {error:#}"),
            );
        }
        // Use the same renderer as launch, but never execute its output. A present
        // launcher does not prove that this host permits namespaces or Seatbelt.
        if cfg!(any(target_os = "macos", target_os = "linux")) {
            match backend::current().and_then(|b| b.render(&policy)) {
                Ok(_) => {}
                Err(error) => report.add(
                    Severity::Error,
                    &name,
                    format!("sandbox rendering: {error:#}"),
                ),
            }
            let launcher = if cfg!(target_os = "macos") {
                "/usr/bin/sandbox-exec"
            } else {
                "/usr/bin/bwrap"
            };
            if !Path::new(launcher).is_file() {
                report.add(
                    Severity::Error,
                    &name,
                    format!("sandbox launcher {launcher} is missing"),
                );
            }
            #[cfg(target_os = "linux")]
            {
                let links = policy.replaceable_links();
                if !links.is_empty() {
                    let message = crate::display::replaceable_links(&links);
                    report.add(Severity::Warning, &name, message);
                }
            }
            if !policy.ignored_denies.is_empty() {
                report.add(
                    Severity::Warning,
                    &name,
                    crate::display::ignored_denies(&policy),
                );
            }
        }
    }
    if !cfg!(any(target_os = "macos", target_os = "linux")) {
        report.add(
            Severity::Warning,
            "platform",
            "configuration analysis only: this OS has no execution backend",
        );
    }
    Ok(report)
}

/// Both spellings of a rule's own path, as a query for `Policy::verdict`.
fn aliases(rule: &Rule) -> BTreeSet<PathBuf> {
    rule.paths().into_iter().cloned().collect()
}

/// Explain ordinary grants that a deny blocks or narrows, without rewriting rules.
/// A blocked grant stays a warning: were it an error, a sandboxed program could stop
/// the next launch by replacing a granted directory with a symlink to a denied one.
fn check_grants(
    report: &mut Report,
    name: &str,
    loaded: &config::LoadedProfile,
    paths: &ContextPaths,
    policy: &Policy,
) {
    let mut seen = BTreeSet::new();
    for rule in &policy.rules {
        let Effect::Allow(access) = rule.effect else {
            continue;
        };
        // Scratch is checked separately; a repeated parent entry adds nothing.
        if rule.field == "runtime.temporary_directory" || !seen.insert((rule.field, &rule.written))
        {
            continue;
        }
        let verdict = policy.verdict(&aliases(rule), access);
        if let Some(deny) = verdict.rule.filter(|_| !verdict.allowed) {
            let repair = grant_repair(loaded, policy, paths, rule, access);
            report.add(
                Severity::Warning,
                name,
                format!(
                    "{} is blocked by deny {}; deny wins. {repair}",
                    describe(rule),
                    describe(deny)
                ),
            );
        } else {
            report_exclusions(report, name, policy, rule);
        }
        let broad = [Path::new("/"), Path::new("/System")];
        if policy.mode == Mode::Closed && broad.contains(&rule.resolved.as_path()) {
            report.add(
                Severity::Warning,
                name,
                format!(
                    "{} exposes broad filesystem trees, including the macOS data volume",
                    describe(rule)
                ),
            );
        }
    }
}

/// Mention denies below an effective grant, which keep their own subtrees closed.
fn report_exclusions(report: &mut Report, name: &str, policy: &Policy, rule: &Rule) {
    let count = policy
        .denies()
        .filter(|deny| deny.resolved != rule.resolved && deny.resolved.starts_with(&rule.resolved))
        .map(|deny| &deny.resolved)
        .collect::<BTreeSet<_>>()
        .len();
    if count > 0 {
        report.add(
            Severity::Info,
            name,
            format!(
                "{} has {count} denied path(s) below it; these exclusions and ancestor rename restrictions remain effective",
                describe(rule)
            ),
        );
    }
}

/// Suggest the override that a blocked grant would need. When only a symlink leads
/// into the deny, suggest reviewing it instead: a sandboxed program may have planted
/// the link, and following such advice would open the path it chose.
fn grant_repair(
    loaded: &config::LoadedProfile,
    policy: &Policy,
    paths: &ContextPaths,
    rule: &Rule,
    access: Access,
) -> String {
    match override_path(loaded, policy, &rule.written, access) {
        Ok(path) if path == rule.written => format!(
            "Remove this entry, or reopen the path with [filesystem.override] {} = [{}]",
            access_key(access),
            toml_path(&path, paths)
        ),
        Ok(_) => format!(
            "It reaches the denied path {} only through a symlink; review who created the link",
            rule.resolved.display()
        ),
        Err(obstacle) => format!("Remove this entry: {obstacle}"),
    }
}

/// Report what each override achieves, or why it is inactive.
fn check_overrides(
    report: &mut Report,
    name: &str,
    loaded: &config::LoadedProfile,
    paths: &ContextPaths,
    policy: &Policy,
) {
    // A repository can carry the project profile, so its exceptions need a review.
    let project = loaded.sources.last() == Some(&paths.cwd.join(".lilbox/profile.toml"));
    let mut seen = BTreeSet::new();
    for rule in policy.overrides() {
        let Effect::Override(access) = rule.effect else {
            continue;
        };
        if cfg!(target_os = "linux") && !rule.resolved.exists() {
            // An absent deny is ignored too, and then there is nothing to reopen.
            let own = aliases(rule);
            let outcome = if policy.denies().any(|deny| deny.matches(&own)) {
                "so Linux cannot reopen it separately: the access of its nearest existing parent applies in this run. Create it before launching"
            } else {
                "and neither does the denied path, so both rules are ignored in this run"
            };
            let message = format!("{} does not exist at startup, {outcome}", describe(rule));
            report.add(Severity::Warning, name, message);
            continue;
        }
        if let Some(reason) = inactive(loaded, policy, rule) {
            // A later profile may repeat the exception, which leaves nothing to fix.
            if !policy.verdict(&aliases(rule), access).allowed {
                report.add(
                    Severity::Warning,
                    name,
                    format!("{} is inactive: {reason}", describe(rule)),
                );
            }
            continue;
        }
        // Linux refuses to launch this combination; rendering reports that error.
        if cfg!(target_os = "linux") && access == Access::Socket && !policy.service_ipc {
            continue;
        }
        let local = project && rule.layer == loaded.documents.len();
        if !seen.insert((rule.field, &rule.written, local)) {
            continue;
        }
        let effect = achievement(loaded, policy, rule);
        if local {
            report.add(Severity::Warning, name, format!("{} {effect}. This comes from the project file .lilbox/profile.toml, which a repository can supply; review it", describe(rule)));
        } else {
            report.add(Severity::Info, name, format!("{} {effect}", describe(rule)));
        }
        report_exclusions(report, name, policy, rule);
    }
}

/// Explain why an override has no effect, or return None when it applies.
fn inactive(loaded: &config::LoadedProfile, policy: &Policy, rule: &Rule) -> Option<String> {
    if rule.escapes(&policy.rules) {
        return Some(format!(
            "a symlink below the denied path redirects it to {}. Nothing is reopened; review who created the link",
            rule.resolved.display()
        ));
    }
    let own = aliases(rule);
    // Report the latest deny, because an override must beat all of them.
    let unbeaten = policy
        .denies()
        .filter(|deny| deny.matches(&own) && !rule.beats(deny))
        .max_by_key(|deny| (deny.locked, deny.layer));
    if let Some(deny) = unbeaten {
        let cause = if deny.locked {
            "lilbox configuration cannot be overridden"
        } else if deny.layer > rule.layer {
            "that profile is applied later. Repeat the override in a child of that profile to reopen it"
        } else {
            "the override is not written inside that deny; a symlink connects them"
        };
        return Some(format!("deny {} wins, because {cause}", describe(deny)));
    }
    if rule.effect == Effect::Override(Access::Socket) && !policy.socket_override_applies(rule) {
        return Some(if policy.network == Network::Deny {
            format!(
                "network = \"deny\" [{}] blocks every socket",
                loaded.origin("network", None)
            )
        } else {
            format!(
                "runtime.service_ipc = false [{}] is applied later and closes Unix sockets",
                loaded.origin("runtime.service_ipc", None)
            )
        });
    }
    None
}

/// Say what an effective override opens and which restriction it beats.
fn achievement(loaded: &config::LoadedProfile, policy: &Policy, rule: &Rule) -> String {
    let own = aliases(rule);
    let mut beaten: Vec<_> = policy
        .denies()
        .filter(|deny| deny.matches(&own) && rule.beats(deny))
        .map(|deny| format!("deny {}", describe(deny)))
        .collect();
    if rule.effect == Effect::Override(Access::Socket) && !policy.service_ipc {
        beaten.push(format!(
            "runtime.service_ipc = false [{}]",
            loaded.origin("runtime.service_ipc", None)
        ));
    }
    if beaten.is_empty() {
        // Disabled credential protection or an absent Linux deny leaves no conflict.
        "acts as an ordinary grant, because no active deny covers it".into()
    } else {
        format!("reopens this path, beating {}", beaten.join(" and "))
    }
}

/// Warn when the working or scratch directory is itself denied.
fn check_launch_paths(
    report: &mut Report,
    name: &str,
    profile: &config::Profile,
    paths: &ContextPaths,
    policy: &Policy,
) {
    let mut required = vec![("current directory", &paths.cwd, Access::Read)];
    if profile.runtime.temporary_directory {
        required.push(("temporary directory", &paths.temporary, Access::Write));
    }
    for (label, path, access) in required {
        let Ok(spellings) = crate::policy::path_aliases(path) else {
            continue;
        };
        let verdict = policy.verdict(&spellings, access);
        if let Some(deny) = verdict.rule.filter(|_| !verdict.allowed) {
            report.add(
                Severity::Warning,
                name,
                format!(
                    "{label} is blocked by deny {}; commands may fail",
                    describe(deny)
                ),
            );
        }
    }
}

/// Use the same glob language as environment filtering for precedence diagnostics.
fn patterns_overlap(a: &str, b: &str) -> bool {
    environment::patterns_overlap(a, b)
}

/// Report invalid rules and precedence surprises using names, never assigned values.
fn check_environment(report: &mut Report, name: &str, profile: &config::Profile) {
    let settings = &profile.environment;
    for error in environment::validation_errors(settings) {
        report.add(Severity::Error, name, error);
    }
    for keep in &settings.keep {
        if !profile.runtime.service_ipc
            && environment::SERVICE_VARIABLES
                .iter()
                .any(|name| environment::matches_pattern(name, &keep.to_ascii_uppercase()))
        {
            report.add(Severity::Warning, name, format!("environment.keep {keep:?}: runtime.service_ipc=false removes matching service pointers"));
        }
        for drop in &settings.drop {
            if patterns_overlap(keep, drop) {
                report.add(Severity::Warning, name, format!("environment.keep {keep:?} overlaps drop {drop:?}; drop wins for matching variables"));
            }
        }
        if environment::keeps_injection(keep) {
            report.add(
                Severity::Warning,
                name,
                format!("environment.keep {keep:?} cannot restore runtime injection variables"),
            );
        }
    }
    let mut seen = BTreeSet::new();
    for (key, value) in &settings.set {
        let upper = key.to_ascii_uppercase();
        if !seen.insert(upper.clone()) {
            report.add(Severity::Warning, name, format!("environment.set {key:?}: case variants are distinct assignments but keep/drop matching is case-insensitive"));
        }
        for drop in &settings.drop {
            if environment::matches_pattern(&upper, &drop.to_ascii_uppercase()) {
                report.add(
                    Severity::Warning,
                    name,
                    format!("environment.set {key:?} is removed by drop {drop:?}"),
                );
            }
        }
        if matches!(
            key.as_str(),
            "HOME" | "PWD" | "LILBOX" | "TMPDIR" | "TMP" | "TEMP" | "OLDPWD"
        ) {
            report.add(
                Severity::Warning,
                name,
                format!(
                    "environment.set {key:?} is overwritten or removed by launch normalization"
                ),
            );
        }
        if key == "PATH"
            && std::env::split_paths(value).any(|p| {
                !p.is_absolute() || p.components().any(|c| c == std::path::Component::ParentDir)
            })
        {
            report.add(
                Severity::Warning,
                name,
                "environment.set PATH contains entries that launch normalization removes",
            );
        }
    }
    for drop in &settings.drop {
        for key in ["HOME", "PWD", "PATH", "LILBOX", "TMPDIR", "TMP", "TEMP"] {
            if environment::matches_pattern(key, &drop.to_ascii_uppercase())
                && (profile.runtime.temporary_directory
                    || !matches!(key, "TMPDIR" | "TMP" | "TEMP"))
            {
                report.add(
                    Severity::Warning,
                    name,
                    format!(
                        "environment.drop {drop:?} cannot remove mandatory launch variable {key}"
                    ),
                );
            }
        }
    }
}
