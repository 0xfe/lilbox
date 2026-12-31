//! Human-readable effective profiles and read-only policy permission queries.
//! Answers describe lilbox rules, not host ACLs, connectivity, or a kernel probe.

use crate::{
    config::{LoadedProfile, Mode, Network},
    display, environment,
    policy::{
        CREDENTIAL_PATHS, ContextPaths, Policy, canonicalize_future, expand_path, path_aliases,
        resolve_path,
    },
    rules::{Access, Effect, Rule, Verdict},
};
use anyhow::{Result, bail};
use clap::ValueEnum;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::{Path, PathBuf},
};

/// Socket that macOS name lookup uses. The Seatbelt backend keeps it open in online
/// profiles when `service_ipc` is false, so queries must not report it as blocked.
pub use crate::backend::seatbelt::RESOLVER_SOCKET as MACOS_RESOLVER_SOCKET;

/// Supported policy questions; path writes mean content writes or ordinary creation.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Capability {
    /// Read a file or list a directory.
    ReadPath,
    /// Write contents or create a path; rename/unlink are separate OS operations.
    WritePath,
    /// Execute a file, subject to its runtime and library dependencies.
    ExecutePath,
    /// Connect to a Unix socket by path, such as a Docker or SSH agent socket.
    ConnectSocket,
    /// Pass an environment variable by name; values are never displayed.
    ReadEnv,
    /// Use networking (this profile has no endpoint-specific rules).
    Network,
}

/// A static policy answer with an explanation rather than an unqualified guarantee.
#[derive(Debug)]
pub struct Answer {
    /// None means this operation depends on native runtime rules we do not approximate.
    pub allowed: Option<bool>,
    /// Matching rule or reason, without any environment assignment values.
    pub reason: String,
    /// Repair instructions and TOML lines, never assignment values from the environment.
    pub advice: Vec<String>,
}

/// Build a definite policy answer.
fn answer(allowed: bool, reason: impl Into<String>) -> Answer {
    Answer {
        allowed: Some(allowed),
        reason: reason.into(),
        advice: Vec::new(),
    }
}

/// Name the file that a repair should edit, after any line needed to create it.
/// Embedded profiles have no file, so their repair goes in a new project child.
fn edit_target(loaded: &LoadedProfile) -> (Option<String>, String) {
    if loaded.documents.last().is_some_and(|d| d.embedded) {
        let parent = loaded.chain.last().unwrap();
        let create = format!(
            "The selected profile is embedded. Create an editable project child with `lilbox init --project --extends {parent}`; if local policy already exists, review its extends before editing it. Run without -p to select local policy."
        );
        (Some(create), ".lilbox/profile.toml".into())
    } else {
        (None, loaded.selection())
    }
}

/// Repair instructions that add one list entry to a table of the selected profile.
fn add_entry(loaded: &LoadedProfile, table: &str, key: &str, value: &str) -> Vec<String> {
    let (create, file) = edit_target(loaded);
    let mut lines: Vec<_> = create.into_iter().collect();
    lines.push(format!("Add this to {file} (preserve existing entries):"));
    lines.extend([format!("[{table}]"), format!("{key} = [{value}]")]);
    lines
}

/// Explain every applicable name filter and the narrowest editable repair.
/// The sentinel contains no user value; proxy-userinfo filtering is value-dependent.
fn environment_answer(loaded: &LoadedProfile, paths: &ContextPaths, input: &str) -> Result<Answer> {
    if !environment::valid_name(input) {
        bail!("expected an environment variable name, not an assignment");
    }
    let profile = &loaded.profile;
    let settings = &profile.environment;
    let probe = environment::build(profile, paths, [(OsString::from(input), OsString::new())])?;
    let allowed = probe.contains_key(std::ffi::OsStr::new(input));
    let upper = input.to_ascii_uppercase();
    let mut result = answer(allowed, "");
    if matches!(input, "HOME" | "PWD" | "PATH" | "LILBOX") {
        result.reason =
            "mandatory launch normalization supplies this name; PATH entries are sanitized".into();
        return Ok(result);
    }
    if matches!(input, "TMPDIR" | "TMP" | "TEMP" | "OLDPWD") {
        result.reason = "launch normalization controls scratch/working-directory variables".into();
        if input == "OLDPWD" {
            result
                .advice
                .push("OLDPWD is always removed; no profile override is supported.".into());
        } else if !allowed {
            result.advice.extend([
                "Set this in the selected profile:".into(),
                "[runtime]".into(),
                "temporary_directory = true".into(),
            ]);
        }
        return Ok(result);
    }
    if let Some(pattern) = environment::INJECTION_PATTERNS
        .iter()
        .find(|p| environment::matches_pattern(&upper, p))
    {
        result.reason = format!("unconditional runtime injection filter {pattern:?}");
        result.advice.push("No profile override is supported: keep cannot restore this name and set rejects it. Use the program's explicit command-line options instead.".into());
        return Ok(result);
    }
    let keep = settings
        .keep
        .iter()
        .find(|p| environment::matches_pattern(&upper, &p.to_ascii_uppercase()));
    let assigned = settings.set.contains_key(input);
    let inherits = settings.inherit.unwrap_or(profile.mode == Mode::Open);
    let sensitive: Vec<_> = environment::SENSITIVE_PATTERNS
        .iter()
        .filter(|p| upper != "AWS_CA_BUNDLE" && environment::matches_pattern(&upper, p))
        .collect();
    let mut reasons = Vec::new();
    if !profile.runtime.service_ipc && environment::SERVICE_VARIABLES.contains(&upper.as_str()) {
        reasons.push("runtime.service_ipc=false removes this service pointer".into());
        result.advice.extend(["To pass this service pointer, also set:".into(), "[runtime]".into(), "service_ipc = true".into(), "This enables service IPC broadly; socket access still depends on network and filesystem rules.".into()]);
    }
    for pattern in &settings.drop {
        if !environment::matches_pattern(&upper, &pattern.to_ascii_uppercase()) {
            continue;
        }
        reasons.push(format!(
            "environment.drop {pattern:?} [{}] overrides keep and set",
            loaded.origin("environment.drop", Some(pattern))
        ));
        // Lists are additive, so every occurrence in the inheritance chain must change.
        for (document, source) in loaded.documents.iter().zip(&loaded.sources) {
            if document
                .fields
                .get("environment")
                .and_then(|v| v.get("drop"))
                .and_then(|v| v.as_array())
                .is_some_and(|items| items.iter().any(|v| v.as_str() == Some(pattern)))
            {
                result.advice.push(format!("Remove or narrow environment.drop entry {pattern:?} in {}{} so it no longer matches {input}. Inherited lists are additive; drop = [] in a child does not clear them.", source.display(), if document.embedded { " (embedded: create a reviewed replacement of this parent first)" } else { "" }));
            }
        }
    }
    if assigned {
        reasons.push(format!(
            "environment.set {input} [{}]; value hidden",
            loaded.origin(&format!("environment.set.{input}"), None)
        ));
    } else if let Some(pattern) = keep {
        reasons.push(format!(
            "environment.keep {pattern:?} [{}] admits the parent variable",
            loaded.origin("environment.keep", Some(pattern))
        ));
    } else {
        if !inherits {
            reasons.push("environment.inherit=false and no matching environment.keep".into());
        }
        if !sensitive.is_empty() {
            reasons.push(format!(
                "built-in sensitive-name filter: {} (explicit keep can override)",
                sensitive
                    .iter()
                    .map(|p| format!("{p:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !inherits || !sensitive.is_empty() {
            let (create, file) = edit_target(loaded);
            result.advice.extend(create);
            result.advice.push(format!(
                "Add this exact name to environment.keep in {file} (preserve existing keep entries):"
            ));
            result
                .advice
                .extend(["[environment]".into(), format!("keep = [{input:?}]")]);
        } else {
            reasons.push("environment.inherit=true; no sensitive-name filter matches".into());
        }
    }
    if !assigned {
        result.advice.push(format!(
            "Export {input} in the parent shell before launching; keep does not create a value."
        ));
    }
    if matches!(
        upper.as_str(),
        "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "FTP_PROXY"
    ) && !settings.keep_proxy_credentials
    {
        result.advice.push("Name-only answer: an inherited proxy URL containing userinfo is still removed. To pass it, set environment.keep_proxy_credentials = true (applies to all inherited proxy URLs).".into());
    }
    result.reason = reasons.join("; ");
    Ok(result)
}

/// Name a rule by key, configured path, and source profile, noting symlinks.
pub fn describe(rule: &Rule) -> String {
    let target = if rule.written == rule.resolved {
        String::new()
    } else {
        format!(" -> {}", rule.resolved.display())
    };
    format!(
        "{} {}{target} [{}]",
        rule.field,
        rule.written.display(),
        rule.origin
    )
}

/// The key of `[filesystem]` or `[filesystem.override]` that gives an access.
pub fn access_key(access: Access) -> &'static str {
    match access {
        Access::Read => "allow_read",
        Access::Write => "allow_write",
        Access::Socket => "allow_sockets",
    }
}

/// Quote a path for a profile, using `~/` below the home directory.
pub fn toml_path(path: &Path, paths: &ContextPaths) -> String {
    let text = match path.strip_prefix(&paths.home) {
        Ok(rest) if rest.as_os_str().is_empty() => "~".into(),
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => path.display().to_string(),
    };
    toml::Value::String(text).to_string()
}

/// Find the spelling that lets an override in the selected profile reopen a denied
/// path, or explain why none can. Candidates are judged by the enforced precedence
/// rule itself, so the advice cannot promise something that a launch would ignore.
pub fn override_path(
    loaded: &LoadedProfile,
    policy: &Policy,
    written: &Path,
    access: Access,
) -> Result<PathBuf, String> {
    let resolved = canonicalize_future(written).map_err(|error| format!("{error:#}"))?;
    let aliases = BTreeSet::from([written.to_path_buf(), resolved.clone()]);
    let denies: Vec<_> = policy.denies().filter(|d| d.matches(&aliases)).collect();
    if denies.iter().any(|d| d.locked) {
        return Err("lilbox configuration is always denied and cannot be overridden".into());
    }
    // An embedded profile is not editable; its repair goes in a later child.
    let embedded = loaded.documents.last().is_some_and(|d| d.embedded);
    let layer = loaded.documents.len() + usize::from(embedded);
    // An override must be written inside each deny as that deny was written, so
    // also translate the queried target back into each deny's own spelling.
    let translated = denies.iter().filter_map(|deny| {
        let rest = resolved.strip_prefix(&deny.resolved).ok()?;
        Some(deny.written.join(rest).components().collect())
    });
    for candidate in std::iter::once(written.to_path_buf()).chain(translated) {
        let rule = Rule {
            effect: Effect::Override(access),
            written: candidate,
            resolved: resolved.clone(),
            layer,
            locked: false,
            field: "filesystem.override",
            origin: String::new(),
        };
        if canonicalize_future(&rule.written).is_ok_and(|p| p == resolved)
            && denies.iter().all(|deny| rule.beats(deny))
            && !rule.escapes(&policy.rules)
        {
            return Ok(rule.written);
        }
    }
    if let Some(deny) = denies
        .iter()
        .find(|d| d.layer == layer && d.resolved == resolved)
    {
        return Err(format!(
            "profile {} itself denies exactly this path; remove its {} entry instead",
            deny.origin, deny.field
        ));
    }
    Err(format!(
        "a symlink connects separately denied paths here; ask about {} instead",
        resolved.display()
    ))
}

/// Explain a deny, and show the exact override that would reopen the path.
fn denied(
    loaded: &LoadedProfile,
    policy: &Policy,
    paths: &ContextPaths,
    written: &Path,
    aliases: &BTreeSet<PathBuf>,
    access: Access,
    deny: &Rule,
) -> Answer {
    // A locked deny decides whatever else matches, because nothing can beat it.
    let locked = policy.denies().find(|d| d.locked && d.matches(aliases));
    let deny = locked.unwrap_or(deny);
    let mut result = answer(false, format!("denied by {}", describe(deny)));
    match override_path(loaded, policy, written, access) {
        Ok(path) => {
            if path != written {
                result.advice.push(format!(
                    "{} leads through a symlink; an override must name the denied path itself.",
                    written.display()
                ));
            }
            result.advice.extend(add_entry(
                loaded,
                "filesystem.override",
                access_key(access),
                &toml_path(&path, paths),
            ));
        }
        Err(obstacle) => result
            .advice
            .push(format!("No override can reopen this path: {obstacle}.")),
    }
    result
}

/// Explain the grant that permits an access, and any deny that it reopens.
fn granted(policy: &Policy, aliases: &BTreeSet<PathBuf>, rule: &Rule) -> Answer {
    let deny = policy
        .denies()
        .filter(|d| rule.beats(d) && d.matches(aliases))
        .max_by_key(|d| d.resolved.components().count());
    answer(
        true,
        match deny {
            Some(deny) => format!("reopened by {}, beating {}", describe(rule), describe(deny)),
            None => format!("covered by grant {}", describe(rule)),
        },
    )
}

/// Evaluate file access with the platform's meaning of a socket override: Linux can
/// only make the whole path visible, while macOS opens the connection alone.
fn path_verdict<'a>(
    policy: &'a Policy,
    aliases: &BTreeSet<PathBuf>,
    access: Access,
) -> Verdict<'a> {
    if !cfg!(target_os = "linux") || access == Access::Write {
        return policy.verdict(aliases, access);
    }
    let socket = policy.verdict(aliases, Access::Socket);
    if socket.allowed && socket.rule.is_some() {
        socket
    } else {
        policy.verdict(aliases, Access::Read)
    }
}

/// Explain file access, or on Linux socket visibility, for one path. `access` also
/// selects the override that a denied caller is told to add.
fn path_answer(
    loaded: &LoadedProfile,
    policy: &Policy,
    paths: &ContextPaths,
    input: &str,
    access: Access,
    execute: bool,
) -> Result<Answer> {
    let written: PathBuf = expand_path(input, paths)?.components().collect();
    let aliases = policy.inspection_aliases(&written)?;
    let mut verdict = path_verdict(policy, &aliases, access);
    // Linux mounts only paths that exist at startup, so an absent grant gives
    // nothing and the nearest existing ancestor decides. Launch creates requested
    // scratch storage first, so the scratch grant counts even before it exists.
    let mut absent = None;
    if let Some(rule) = verdict.rule.filter(|_| cfg!(target_os = "linux")) {
        let scratch = loaded.profile.runtime.temporary_directory
            && path_aliases(&paths.temporary)?.contains(&rule.resolved);
        if verdict.allowed && !scratch && !rule.resolved.try_exists()? {
            let existing = rule.resolved.ancestors().find(|p| p.exists());
            let existing = existing.unwrap_or(Path::new("/")).to_path_buf();
            verdict = path_verdict(policy, &BTreeSet::from([existing]), access);
            absent = Some(rule);
        }
    }
    let note = absent.map_or(String::new(), |rule| {
        format!(
            "; {} does not exist at startup, so Linux cannot apply it",
            describe(rule)
        )
    });
    if let Some(deny) = verdict.rule.filter(|r| r.effect == Effect::Deny) {
        let mut result = denied(loaded, policy, paths, &written, &aliases, access, deny);
        if let Some(rule) = absent.filter(|r| matches!(r.effect, Effect::Override(_))) {
            // The profile already contains the right override; only its target is missing.
            result.advice = vec![format!(
                "Create {} before launching so that the override can apply.",
                rule.written.display()
            )];
        }
        result.reason.push_str(&note);
        return Ok(result);
    }
    if let Some(root) = verdict
        .rule
        .filter(|r| r.field == "filesystem.private_directory.path")
    {
        if aliases.contains(&root.resolved) {
            return Ok(answer(
                true,
                format!("private tmpfs at {}", root.written.display()),
            ));
        }
        return Ok(answer(
            access == Access::Write,
            format!(
                "unlisted host entry is hidden; new entries are private to this run [{}]",
                root.origin
            ),
        ));
    }
    // Native runtime mounts and device operations are not ordinary subtree grants.
    // Give an honest indeterminate answer rather than inventing an allow/deny.
    if cfg!(target_os = "linux")
        && aliases
            .iter()
            .any(|p| ["/proc", "/dev", "/sys"].iter().any(|r| p.starts_with(r)))
    {
        return Ok(Answer { allowed: None, advice: Vec::new(), reason: "Linux private runtime mounts have operation-specific permissions; inspect `lilbox policy`".into() });
    }
    if execute && policy.mode == Mode::Closed && !policy.basic_runtime {
        return Ok(answer(
            false,
            format!(
                "closed mode requires runtime.basic for execution (runtime.basic = false [{}])",
                loaded.origin("runtime.basic", None)
            ),
        ));
    }
    if let Some(rule) = verdict.rule {
        return Ok(granted(policy, &aliases, rule));
    }
    if !verdict.allowed && aliases.iter().any(|p| policy.view(p).is_some()) {
        return Ok(answer(
            false,
            "blocked by private directory entry permissions",
        ));
    }
    let mode = loaded.origin("mode", None);
    if policy.mode == Mode::Open {
        return Ok(answer(
            true,
            format!("open filesystem baseline and no deny covers this path (mode = open [{mode}])"),
        ));
    }
    if policy.basic_runtime
        && aliases
            .iter()
            .any(|p| p == Path::new("/") || p.starts_with("/dev"))
    {
        return Ok(Answer { allowed: None, advice: Vec::new(), reason: "basic runtime has operation-specific device/root permissions; inspect `lilbox policy`".into() });
    }
    Ok(answer(
        false,
        format!("closed filesystem baseline with no matching grant (mode = closed [{mode}]){note}"),
    ))
}

/// Explain connecting to a named Unix socket. Networking, service IPC, and path
/// rules can each block it, and the repair differs for each.
fn socket_answer(
    loaded: &LoadedProfile,
    policy: &Policy,
    paths: &ContextPaths,
    input: &str,
) -> Result<Answer> {
    let written: PathBuf = expand_path(input, paths)?.components().collect();
    let aliases = policy.inspection_aliases(&written)?;
    let (create, file) = edit_target(loaded);
    // Repair for a scalar setting, which replaces the inherited value.
    let set = |lines: &[&str]| -> Vec<String> {
        let heading = format!("Set this in {file}:");
        create
            .iter()
            .cloned()
            .chain([heading])
            .chain(lines.iter().map(|line| line.to_string()))
            .collect()
    };
    if policy.network == Network::Deny {
        let origin = loaded.origin("network", None);
        let mut result = answer(
            false,
            format!("network = \"deny\" [{origin}] blocks every socket, including Unix sockets"),
        );
        result.advice = set(&["network = \"allow\""]);
        result.advice.push("This enables all networking. No socket override can apply without it; ask again afterwards, because runtime.service_ipc and path rules still apply.".into());
        return Ok(result);
    }
    let ipc = format!(
        "runtime.service_ipc = {} [{}]",
        policy.service_ipc,
        loaded.origin("runtime.service_ipc", None)
    );
    if cfg!(target_os = "linux") && policy.service_ipc {
        // Visibility is the only per-path control, so the file rules decide.
        let mut result = path_answer(loaded, policy, paths, input, Access::Socket, false)?;
        result.reason = format!("{ipc}; path visibility decides: {}", result.reason);
        if result.allowed == Some(false) {
            if result.advice.is_empty() {
                let path = toml_path(&written, paths);
                result.advice = add_entry(loaded, "filesystem", "allow_read", &path);
            }
            result
                .advice
                .push("On Linux a reachable socket path is also readable.".into());
        }
        return Ok(result);
    }
    let verdict = policy.verdict(&aliases, Access::Socket);
    let macos = cfg!(target_os = "macos");
    let resolver = macos && aliases.contains(Path::new(MACOS_RESOLVER_SOCKET));
    let file_note = if macos {
        "A socket override does not allow reading files there."
    } else {
        "On Linux, a socket override also makes the path readable."
    };
    match verdict.rule {
        Some(deny) if !verdict.allowed => {
            let access = Access::Socket;
            let mut result = denied(loaded, policy, paths, &written, &aliases, access, deny);
            if !policy.service_ipc && !resolver {
                result.reason.push_str(&format!("; {ipc} also blocks it"));
            }
            result.advice.push(file_note.into());
            Ok(result)
        }
        Some(rule) => {
            let mut result = granted(policy, &aliases, rule);
            if !policy.service_ipc {
                result.reason.push_str(&format!(" and {ipc}"));
            }
            result.advice.push(file_note.into());
            Ok(result)
        }
        None if verdict.allowed => Ok(answer(
            true,
            format!("{ipc} and no deny covers this path; sockets need no filesystem grant"),
        )),
        None if resolver => Ok(answer(
            true,
            format!("name lookup uses this socket, so it stays open despite {ipc}"),
        )),
        None => {
            let mut result = answer(false, format!("{ipc} blocks Unix sockets"));
            let path = toml_path(&written, paths);
            result.advice = add_entry(loaded, "filesystem.override", "allow_sockets", &path);
            result.advice.push(file_note.into());
            Ok(result)
        }
    }
}

/// Explain one capability using the same resolved policy and environment as launch.
/// This never opens the queried file, executes a target, or connects to a service.
pub fn cani(
    loaded: &LoadedProfile,
    policy: &Policy,
    paths: &ContextPaths,
    capability: Capability,
    argument: Option<&str>,
) -> Result<Answer> {
    if matches!(capability, Capability::Network) {
        if argument.is_some() {
            bail!("network takes no argument; policy is not endpoint-specific");
        }
        return Ok(answer(
            policy.network == Network::Allow,
            format!(
                "network = {:?} [{}]",
                policy.network,
                loaded.origin("network", None)
            ),
        ));
    }
    let input = argument
        .ok_or_else(|| anyhow::anyhow!("this capability requires a path or environment name"))?;
    let path = |access, execute| path_answer(loaded, policy, paths, input, access, execute);
    match capability {
        Capability::ReadPath => path(Access::Read, false),
        Capability::WritePath => path(Access::Write, false),
        Capability::ExecutePath => path(Access::Read, true),
        Capability::ConnectSocket => socket_answer(loaded, policy, paths, input),
        Capability::ReadEnv => environment_answer(loaded, paths, input),
        Capability::Network => unreachable!("answered above"),
    }
}

/// Append a styled section heading to a profile report.
fn heading(output: &mut String, title: &str, color: bool) {
    output.push_str(&format!("\n{}\n", display::paint(title, "1;36", color)));
}

/// Add a scalar with optional provenance, escaping all profile-controlled text.
fn scalar(
    output: &mut String,
    label: &str,
    value: impl std::fmt::Display,
    origin: &str,
    origins: bool,
) {
    output.push_str(&format!(
        "  {label}: {}{}\n",
        display::safe(&value.to_string()),
        if origins {
            format!("  [{}]", display::safe(origin))
        } else {
            String::new()
        }
    ));
}

/// Show a small sample of a list; --all expands it without truncating individual entries.
fn list(output: &mut String, label: &str, items: Vec<(String, String)>, all: bool, origins: bool) {
    output.push_str(&format!("  {label} ({}):\n", items.len()));
    let limit = if all { items.len() } else { 3 };
    if items.is_empty() {
        output.push_str("    (none)\n");
    }
    for (value, origin) in items.iter().take(limit) {
        output.push_str(&format!(
            "    • {}{}\n",
            display::safe(value),
            if origins {
                format!("  [{}]", display::safe(origin))
            } else {
                String::new()
            }
        ));
    }
    if items.len() > limit {
        output.push_str(&format!(
            "    … {} more items (use --all)\n",
            items.len() - limit
        ));
    }
}

/// Label a rule's source, naming the setting when it is not an ordinary list entry.
fn rule_origin(rule: &Rule) -> String {
    let implicit = [
        "filesystem.protect_credentials",
        "runtime.temporary_directory",
    ];
    if implicit.contains(&rule.field) {
        format!("{}: {}", rule.field, rule.origin)
    } else {
        rule.origin.clone()
    }
}

/// Both spellings of every rule with this effect. The first profile that introduces
/// a path is its origin, because lists are additive.
fn path_entries(policy: &Policy, effect: Effect) -> Vec<(String, String)> {
    let mut entries = BTreeMap::new();
    for rule in policy
        .rules
        .iter()
        .filter(|r| r.effect == effect && !r.field.starts_with("filesystem.private_directory."))
    {
        for path in rule.paths() {
            entries.entry(path).or_insert_with(|| rule_origin(rule));
        }
    }
    entries
        .into_iter()
        .map(|(path, origin)| (path.display().to_string(), origin))
        .collect()
}

/// Origins of absent Linux denies. Their rules were dropped at startup, so match the
/// remaining paths against the inputs that could have produced them.
fn ignored_entries(
    loaded: &LoadedProfile,
    policy: &Policy,
    paths: &ContextPaths,
) -> Vec<(String, String)> {
    let names = |input: &str, path: &PathBuf| {
        resolve_path(input, paths).is_ok_and(|aliases| aliases.contains(path))
    };
    let origin = |path: &PathBuf| {
        let configured = &loaded.profile.filesystem.deny;
        if let Some(input) = configured.iter().find(|input| names(input, path)) {
            loaded.origin("filesystem.deny", Some(input))
        } else if CREDENTIAL_PATHS.iter().any(|input| names(input, path)) {
            let field = "filesystem.protect_credentials";
            format!("{field}: {}", loaded.origin(field, None))
        } else {
            "mandatory configuration protection".into()
        }
    };
    policy
        .ignored_denies
        .iter()
        .map(|path| (path.display().to_string(), origin(path)))
        .collect()
}

/// Display effective permissions and optional per-field/per-item inheritance origins.
/// Assignment names are shown, but their values may be secrets and remain hidden.
pub fn show(
    loaded: &LoadedProfile,
    policy: &Policy,
    paths: &ContextPaths,
    all: bool,
    origins: bool,
    color: bool,
) -> String {
    let p = &loaded.profile;
    let mut output = display::paint("Effective profile", "1;36", color) + "\n";
    scalar(
        &mut output,
        "extends",
        loaded
            .chain
            .iter()
            .rev()
            .cloned()
            .collect::<Vec<_>>()
            .join(" -> "),
        "",
        false,
    );
    scalar(&mut output, "profile path", loaded.selection(), "", false);
    scalar(
        &mut output,
        "selection",
        &loaded.selection_reason,
        "",
        false,
    );
    scalar(
        &mut output,
        "Working directory",
        paths.cwd.display(),
        "",
        false,
    );
    scalar(
        &mut output,
        "mode",
        if p.mode == Mode::Open {
            "open"
        } else {
            "closed"
        },
        &loaded.origin("mode", None),
        origins,
    );
    scalar(
        &mut output,
        "network",
        format!("{:?}", policy.network).to_ascii_lowercase(),
        &loaded.origin("network", None),
        origins,
    );
    heading(&mut output, "Filesystem", color);
    scalar(
        &mut output,
        "filesystem.protect_credentials",
        p.filesystem.protect_credentials,
        &loaded.origin("filesystem.protect_credentials", None),
        origins,
    );

    for (field, _, effect) in p.filesystem.rules() {
        let entries = path_entries(policy, effect);
        list(&mut output, field, entries, all, origins);
    }
    for view in &policy.private_directories {
        scalar(
            &mut output,
            "filesystem.private_directory.path",
            view.root.written.display(),
            &view.root.origin,
            origins,
        );
        for field in [
            "filesystem.private_directory.read_only",
            "filesystem.private_directory.read_write",
        ] {
            let entries = policy
                .rules
                .iter()
                .filter(|r| r.field == field && r.resolved.starts_with(&view.root.resolved))
                .map(|r| (r.written.display().to_string(), r.origin.clone()))
                .collect();
            list(&mut output, field, entries, all, origins);
        }
    }
    if !policy.ignored_denies.is_empty() {
        let entries = ignored_entries(loaded, policy, paths);
        let label = "Ignored absent denies (Linux)";
        list(&mut output, label, entries, all, origins);
    }
    heading(&mut output, "Environment", color);
    scalar(
        &mut output,
        "environment.keep_proxy_credentials",
        p.environment.keep_proxy_credentials,
        &loaded.origin("environment.keep_proxy_credentials", None),
        origins,
    );
    scalar(
        &mut output,
        "environment.inherit",
        p.environment.inherit.unwrap_or(p.mode == Mode::Open),
        &loaded.origin("environment.inherit", None),
        origins,
    );

    for (label, field, entries) in [
        ("environment.keep", "environment.keep", &p.environment.keep),
        ("environment.drop", "environment.drop", &p.environment.drop),
    ] {
        list(
            &mut output,
            label,
            entries
                .iter()
                .map(|v| (v.clone(), loaded.origin(field, Some(v))))
                .collect(),
            all,
            origins,
        );
    }
    list(
        &mut output,
        "environment.set (values hidden)",
        p.environment
            .set
            .keys()
            .map(|key| {
                (
                    key.clone(),
                    loaded.origin(&format!("environment.set.{key}"), None),
                )
            })
            .collect(),
        all,
        origins,
    );
    list(
        &mut output,
        "Always-blocked injection patterns",
        environment::INJECTION_PATTERNS
            .iter()
            .map(|p| (p.to_string(), "built-in environment filter".into()))
            .collect(),
        all,
        origins,
    );
    heading(&mut output, "Runtime", color);

    scalar(
        &mut output,
        "runtime.basic",
        p.runtime.basic,
        &loaded.origin("runtime.basic", None),
        origins,
    );
    scalar(
        &mut output,
        "runtime.temporary_directory",
        p.runtime.temporary_directory,
        &loaded.origin("runtime.temporary_directory", None),
        origins,
    );
    scalar(
        &mut output,
        "runtime.service_ipc",
        p.runtime.service_ipc,
        &loaded.origin("runtime.service_ipc", None),
        origins,
    );
    // Name the setting that decided, which may be another one.
    let clipboard = match p.runtime.clipboard {
        None => "follows mode and runtime.service_ipc".into(),
        Some(true) if !policy.clipboard => format!(
            "closed by runtime.service_ipc = false [{}]",
            loaded.origin("runtime.service_ipc", None)
        ),
        Some(_) => loaded.origin("runtime.clipboard", None),
    };
    scalar(
        &mut output,
        "runtime.clipboard",
        policy.clipboard,
        &clipboard,
        origins,
    );
    scalar(
        &mut output,
        "runtime.keychain (macOS)",
        p.runtime.keychain,
        &loaded.origin("runtime.keychain", None),
        origins,
    );
    if p.runtime.temporary_directory {
        scalar(
            &mut output,
            "runtime.temp_dir",
            &p.runtime.temp_dir,
            &loaded.origin("runtime.temp_dir", None),
            origins,
        );
        scalar(
            &mut output,
            "temporary path",
            paths.temporary.display(),
            "",
            false,
        );
        if p.runtime.temp_dir == "private"
            || (p.runtime.temp_dir == "auto" && !paths.cwd.join(".lilbox").is_dir())
        {
            scalar(
                &mut output,
                "temporary storage",
                if cfg!(target_os = "linux") {
                    "per-invocation tmpfs"
                } else {
                    "per-invocation directory (run-PENDING allocated at launch)"
                },
                "",
                false,
            );
        }
    }
    output
        .push_str("\nStatic policy view; host permissions and native runtime rules still apply.\n");
    if !origins {
        output.push_str("Use --origins to see where each setting came from.\n");
    }
    output
}
