//! Host diagnostics with actual, bounded sandbox probes of startup and name lookup.
//! The requested executable is only located and inspected; it is never run.

use crate::{
    backend, config, display, environment, inspect, launch,
    policy::{ContextPaths, Policy},
    temporary,
};
use anyhow::{Context, Result, bail};
use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

/// Longest time that one probe may run before it is killed.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Finding label; Linux has no lookup that is guaranteed to stay on this host.
const DNS_LABEL: &str = if cfg!(target_os = "macos") {
    "DNS"
} else {
    "DNS configuration"
};

/// Fixed OS tool that exercises name lookup inside the selected profile.
/// macOS: recent versions of mDNSResponder answer this name themselves; macOS 15 does
/// not, see `host_answers`. Plain `localhost` would come from /etc/hosts and prove
/// nothing. nc uses the system resolver; dig and host do not.
/// Linux: only read the resolver configuration.
const DNS_PROBE: &[&str] = if cfg!(target_os = "macos") {
    &[
        "/usr/bin/nc",
        "-v",
        "-z",
        "-G",
        "1",
        "lilbox-probe.localhost",
        "9",
    ]
} else {
    &["/usr/bin/cat", "/etc/resolv.conf"]
};

/// Return executable regular files, checking the process user's access.
#[cfg(unix)]
fn executable(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    path.is_file() && unsafe { libc::access(cpath.as_ptr(), libc::X_OK) == 0 }
}

/// Unsupported hosts cannot certify executable availability.
#[cfg(not(unix))]
fn executable(_path: &Path) -> bool {
    false
}

/// Locate exactly as a child would, using the sanitized PATH rather than ambient PATH.
fn locate(
    program: &OsStr,
    paths: &ContextPaths,
    environment: &environment::ChildEnvironment,
) -> Result<PathBuf> {
    if program.is_empty() {
        bail!("empty executable name");
    }
    let path = Path::new(program);
    if path.is_absolute() || path.components().count() > 1 {
        let path = paths.cwd.join(path);
        if executable(&path) {
            return Ok(path);
        }
    } else if let Some(path) = environment.get(OsStr::new("PATH")) {
        for directory in std::env::split_paths(path) {
            let candidate = directory.join(program);
            if executable(&candidate) {
                return Ok(candidate);
            }
        }
    }
    bail!(
        "executable {:?} is missing or not executable in the filtered PATH",
        program
    )
}

/// Print a check and its specific remediation without interpreting terminal controls.
fn finding(label: &str, result: Result<String>, remedy: &str) -> bool {
    match result {
        Ok(message) => {
            println!("PASS {label}: {}", display::safe(&message));
            true
        }
        Err(error) => {
            println!("FAIL {label}: {}", display::safe(&format!("{error:#}")));
            println!("  Remedy: {}", display::safe(remedy));
            false
        }
    }
}

/// Run a prepared command to completion, killing it at the deadline. Return its
/// status and the start of its error output; ordinary output is discarded.
fn run_bounded(command: &mut Command) -> Result<(ExitStatus, String)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut log = tempfile::tempfile()?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log.try_clone()?)
        .spawn()
        .context("cannot start the sandbox probe")?;
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("probe timed out after {} seconds", PROBE_TIMEOUT.as_secs());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    log.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    log.take(16384).read_to_end(&mut bytes)?;
    Ok((status, String::from_utf8_lossy(&bytes).trim().to_owned()))
}

/// Start the embedded isolated profile through the real CLI/launch path.
/// Disposable HOME/CWD/config prevent project overrides and contain macOS scratch.
fn startup_probe() -> Result<String> {
    let root = tempfile::tempdir()?;
    let (status, log) = run_bounded(
        Command::new(std::env::current_exe()?)
            .env_clear()
            .env("HOME", root.path())
            .env("NO_COLOR", "1")
            .current_dir(root.path())
            .arg("--config-dir")
            .arg(root.path().join("config"))
            .args(["-p", "isolated", "exec", "/usr/bin/true"]),
    )?;
    if !status.success() {
        bail!("sandbox probe exited {status}: {log}");
    }
    Ok(if cfg!(target_os = "linux") {
        "isolated /usr/bin/true succeeded: user/mount/PID/network namespaces, seccomp and private tmpfs initialized"
    } else { "isolated /usr/bin/true succeeded under Seatbelt" }.into())
}

/// What the name lookup probe established about the selected profile.
#[derive(Debug, PartialEq)]
enum Lookup {
    /// Lookup, or on Linux its configuration, works.
    Works(String),
    /// Lookup is broken inside this profile.
    Broken(String),
    /// The probe could not tell, which is not evidence of a problem.
    Unknown(String),
}

/// Interpret the probe's exit status and error output. Only the resolver's own error
/// counts as a failure; a profile that cannot run the tool proves nothing.
fn interpret_lookup(success: bool, log: &str) -> Lookup {
    let detail = log.lines().next().unwrap_or("no error output").to_owned();
    if cfg!(target_os = "macos") {
        // Reaching the connection attempt, even a refused one, means the name resolved.
        if success || log.contains("connectx to") {
            return Lookup::Works(
                "lilbox-probe.localhost resolved inside the selected profile (answered on this host)"
                    .into(),
            );
        } else if log.contains("getaddrinfo") {
            return Lookup::Broken(format!("name lookup failed: {detail}"));
        }
    } else if success {
        return Lookup::Works("/etc/resolv.conf is readable inside the selected profile; no name was looked up, so this does not prove that DNS works".into());
    } else if log.contains("/etc/resolv.conf") {
        return Lookup::Broken(format!("cannot read the resolver configuration: {detail}"));
    }
    Lookup::Unknown(format!(
        "{} could not run in this profile: {detail}",
        DNS_PROBE[0]
    ))
}

/// Test name lookup inside the selected profile. The profile's scratch capability is
/// off, so no project or home directory is created; every other rule is unchanged.
fn dns_probe(loaded: &mut config::LoadedProfile, paths: &ContextPaths) -> Result<Lookup> {
    if !cfg!(any(target_os = "macos", target_os = "linux")) {
        return Ok(Lookup::Unknown("no probe exists for this platform".into()));
    }
    loaded.profile.runtime.temporary_directory = false;
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut policy = loaded.policy(paths)?;
    // Opening selected sockets needs lilbox to answer requests during the run. The
    // probe uses no socket, so it runs with all of them closed instead.
    #[cfg(target_os = "linux")]
    policy
        .rules
        .retain(|rule| rule.effect != crate::rules::Effect::Override(crate::rules::Access::Socket));
    if policy.network == config::Network::Deny {
        let origin = loaded.origin("network", None);
        return Ok(Lookup::Unknown(format!(
            "the selected profile is offline (network = \"deny\" [{origin}])"
        )));
    }
    let execute = inspect::Capability::ExecutePath;
    let answer = inspect::cani(loaded, &policy, paths, execute, Some(DNS_PROBE[0]))?;
    if answer.allowed != Some(true) {
        return Ok(Lookup::Unknown(format!(
            "the selected profile cannot run {}: {}",
            DNS_PROBE[0], answer.reason
        )));
    }
    if !executable(Path::new(DNS_PROBE[0])) {
        return Ok(Lookup::Unknown(format!("{} is missing", DNS_PROBE[0])));
    }
    if cfg!(target_os = "linux") && std::fs::read("/etc/resolv.conf").is_err() {
        return Ok(Lookup::Unknown(
            "this host has no readable /etc/resolv.conf".into(),
        ));
    }
    let environment = environment::build(&loaded.profile, paths, std::env::vars_os())?;
    let argv: Vec<_> = DNS_PROBE.iter().map(Into::into).collect();
    let backend = backend::current()?;
    // Same confinement as a real launch. `prepared` owns the backend's descriptors.
    let mut prepared = launch::confined(backend.as_ref(), &policy, &argv, environment)?;
    loaded.revalidate()?;
    let (status, log) = run_bounded(&mut prepared.command)?;
    let result = interpret_lookup(status.success(), &log);
    let Lookup::Broken(message) = result else {
        return Ok(result);
    };
    // Name the responsible rule when the static policy already explains the failure.
    let (capability, path) = dns_dependency();
    let answer = inspect::cani(loaded, &policy, paths, capability, Some(path))?;
    if answer.allowed == Some(false) {
        return Ok(Lookup::Broken(format!(
            "{message}; {path}: {}",
            answer.reason
        )));
    }
    // Do not blame the profile for a name that this host never resolves. This runs
    // last, because the lookup may start threads and later launches must not see any.
    if cfg!(target_os = "macos") && !host_answers() {
        return Ok(Lookup::Unknown(
            "this macOS version does not resolve the local test name, even outside the sandbox; no rule blocks the system resolver".into(),
        ));
    }
    Ok(Lookup::Broken(message))
}

/// Whether the macOS test name resolves without a sandbox.
fn host_answers() -> bool {
    use std::net::ToSocketAddrs;
    ("lilbox-probe.localhost", 9).to_socket_addrs().is_ok()
}

/// The one path that name lookup needs, as a query for `inspect::cani`.
fn dns_dependency() -> (inspect::Capability, &'static str) {
    if cfg!(target_os = "macos") {
        (
            inspect::Capability::ConnectSocket,
            inspect::MACOS_RESOLVER_SOCKET,
        )
    } else {
        (inspect::Capability::ReadPath, "/etc/resolv.conf")
    }
}

/// Print the name lookup check; only a demonstrated failure fails doctor.
fn check_dns(loaded: &mut config::LoadedProfile, paths: &ContextPaths) -> bool {
    let result = match dns_probe(loaded, paths) {
        Ok(Lookup::Works(message)) => Ok(message),
        Ok(Lookup::Broken(message)) => Err(anyhow::anyhow!(message)),
        Ok(Lookup::Unknown(reason)) => {
            println!("SKIP {DNS_LABEL}: {}", display::safe(&reason));
            return true;
        }
        Err(error) => Err(error),
    };
    finding(
        DNS_LABEL,
        result,
        if cfg!(target_os = "macos") {
            "Programs in this profile cannot resolve host names. Run `lilbox profile cani connect-socket /private/var/run/mDNSResponder` (with the same -p) to find a blocking rule, then remove or narrow it. If that is allowed, check that names resolve outside the sandbox, then rerun doctor."
        } else {
            "Programs in this profile probably cannot resolve host names. Run `lilbox profile cani read-path /etc/resolv.conf` (with the same -p) to find a blocking rule. If the file is a symlink, also add its path to filesystem.allow_read so that its target is mounted, then rerun doctor."
        },
    )
}

/// Map backend evidence to an explicit next step without altering host security policy.
fn startup_remedy(error: &str) -> &'static str {
    if error.contains("timed out") {
        "The probe was killed after 10 seconds. Check host load and retry from an ordinary host terminal; investigate a repeatedly stalled sandbox launcher."
    } else if error.contains("sandbox_apply") {
        "Run doctor from an ordinary macOS terminal outside any enclosing sandbox; nested Seatbelt initialization is blocked on this host."
    } else if error.contains("seccomp") {
        "Ask the host/container administrator to permit seccomp filter installation and confirm kernel seccomp support; then rerun doctor."
    } else if error.contains("unshare")
        || error.contains("uid map")
        || error.contains("namespace")
        || error.contains("Permission denied")
        || error.contains("Operation not permitted")
    {
        "Ask the host administrator to permit bubblewrap user namespaces in AppArmor/container policy. On Ubuntu, grant userns to /usr/bin/bwrap in its AppArmor profile. Retry on the host if the container forbids namespace creation."
    } else if error.contains("Unknown option") || error.contains("unrecognized option") {
        "Upgrade /usr/bin/bwrap to bubblewrap 0.6.3 or newer using your distribution's package manager."
    } else if error.contains("No such file") || error.contains("not found") {
        "Install the missing launcher or /usr/bin/true named above (Linux: bubblewrap and coreutils; macOS: restore the OS tools), then rerun doctor."
    } else {
        "Inspect the launcher error above. Retry from an ordinary terminal on supported macOS or Linux x86_64/aarch64; restore missing OS files or correct the named host restriction."
    }
}

/// Keep trust repairs distinct from missing-name and malformed-policy repairs.
fn configuration_remedy(error: &str) -> &'static str {
    if error.contains("untrusted profile path") {
        "Review the named path's owner and contents. Set ownership to the effective user or root if appropriate, and run chmod go-w on that specific path. Do not bypass trust for an unreviewed repository."
    } else if error.contains("dangling") || error.contains("not a directory") {
        "Repair the named symlink/parent directory so it resolves to the intended trusted profile location; rerun doctor."
    } else if error.contains("No such file") || error.contains("cannot read profile") {
        "Use `lilbox profile list` to choose an existing name or correct the reported extends parent. Restore the missing profile at the printed path; review any symlink target before repairing it."
    } else if error.contains("cycle") || error.contains("64 profiles") {
        "Edit the reported extends chain to remove the cycle or reduce it to at most 64 profiles; rerun `lilbox check`."
    } else {
        "Correct the reported TOML field/schema at the named source path, then run `lilbox check` and rerun doctor."
    }
}

/// Resolve common policy validation failures to the configuration knob that repairs them.
fn policy_remedy(error: &str) -> &'static str {
    if error.contains("filesystem.override") {
        "Correct the named [filesystem.override] entry: it must be a denied path, or something below one, written as the deny is written. Run `lilbox profile cani read-path PATH` for the exact entry; rerun `lilbox check`."
    } else if error.contains("temporary") || error.contains("scratch") || error.contains("0700") {
        "Choose an owned, non-symlink mode-0700 directory using runtime.temp_dir, or use temp_dir = \"private\". Repair the specific unsafe scratch path named above; rerun doctor."
    } else if error.contains("runtime.basic") {
        "Set runtime.basic = true for ordinary command execution in a closed profile; rerun `lilbox check`."
    } else if error.contains("runtime.clipboard") {
        "Correct runtime.clipboard as described above. Linux controls the clipboard together with other desktop access through runtime.service_ipc; rerun `lilbox check`."
    } else if error.contains("keychain") {
        "Remove runtime.keychain = false from a Linux profile; that restriction is supported only on macOS."
    } else if error.contains("environment.") {
        "Correct the named environment rule: keep/drop accept ASCII whole-name globs (* and ?), set accepts valid variable names, and injection hooks cannot be set. Run `lilbox profile cani read-env NAME` for a specific permission repair."
    } else {
        "Correct the reported field or path in the selected profile; use absolute, ~/ or CWD-relative paths without .. and repair dangling links. Run `lilbox check` for individual diagnostics."
    }
}

/// Separate executable lookup failures from a located tool's static policy denial.
fn check_executable(
    program: &OsStr,
    paths: &ContextPaths,
    env: &environment::ChildEnvironment,
    loaded: &config::LoadedProfile,
    policy: &Policy,
) -> bool {
    let path = match locate(program, paths, env) {
        Ok(path) => path,
        Err(error) => {
            return finding(
                "executable discovery",
                Err(error),
                "Install the named program or pass its absolute path to `lilbox doctor PROGRAM`. Add its absolute bin directory to the parent PATH and keep PATH in [environment]. Check execute permission on the file and search permission on its parents.",
            );
        }
    };
    println!(
        "PASS executable discovery: {}",
        display::safe(&path.display().to_string())
    );
    let permission = (|| {
        let text = path
            .to_str()
            .context("executable path must be valid UTF-8 for policy inspection")?;
        let answer = inspect::cani(
            loaded,
            policy,
            paths,
            inspect::Capability::ExecutePath,
            Some(text),
        )?;
        if answer.allowed != Some(true) {
            bail!("{}: {}", path.display(), answer.reason);
        }
        Ok("static execute permission allowed; program and dependencies not run".into())
    })();
    finding(
        "executable permission",
        permission,
        "Add the executable's narrow directory to filesystem.allow_read. If a deny blocks it, run `lilbox profile cani execute-path PATH` for the exact [filesystem.override] entry. Check `lilbox profile show --origins` and review interpreter/library grants.",
    )
}

/// Check independent prerequisites even when the selected policy cannot load.
pub fn run(
    paths: &ContextPaths,
    selected: Option<&str>,
    allow_shared: bool,
    program: Option<&OsStr>,
) -> Result<bool> {
    println!("lilbox doctor (probes run only fixed OS tools, never your program)");
    let launcher = if cfg!(target_os = "macos") {
        "/usr/bin/sandbox-exec"
    } else {
        "/usr/bin/bwrap"
    };
    let mut passed = finding(
        "backend",
        backend::current().and_then(|_| {
            if !executable(Path::new(launcher)) {
                bail!("{launcher} is missing or not executable");
            }
            Ok(launcher.into())
        }),
        if cfg!(target_os = "linux") {
            "Install bubblewrap 0.6.3+ using your distribution's package manager (Debian/Ubuntu: sudo apt install bubblewrap); verify /usr/bin/bwrap is executable."
        } else {
            "Run on supported macOS with executable /usr/bin/sandbox-exec; restore the OS tool if missing."
        },
    );
    let probe = startup_probe();
    let remedy = startup_remedy(
        probe
            .as_ref()
            .err()
            .map(|error| format!("{error:#}"))
            .as_deref()
            .unwrap_or(""),
    );
    let starts = finding("sandbox startup", probe, remedy);
    passed &= starts;
    let loaded = config::load_selected(&paths.config, Some(&paths.cwd), selected, allow_shared);
    match loaded {
        Err(error) => {
            let remedy = configuration_remedy(&format!("{error:#}"));
            finding("configuration trust/resolution", Err(error), remedy);
            passed = false;
            println!(
                "SKIP executable discovery and {DNS_LABEL}: selected configuration is invalid; repair it and rerun doctor."
            );
        }
        Ok(mut loaded) => {
            println!(
                "PASS configuration trust/resolution: {}",
                display::safe(&loaded.selection())
            );
            println!("  Selection: {}", display::safe(&loaded.selection_reason));
            if allow_shared {
                println!(
                    "  WARNING: --allow-shared-profiles disables ownership/mode checks; identities are still checked."
                );
            }
            let mut paths = paths.clone();
            let prepared = (|| {
                let kind = temporary::select(&loaded.profile, &mut paths)?;
                temporary::validate(kind, &paths)?;
                let policy = loaded.policy(&paths)?;
                backend::current()?.render(&policy)?;
                let env = environment::build(&loaded.profile, &paths, std::env::vars_os())?;
                Ok((policy, env))
            })();
            match prepared {
                Err(error) => {
                    let remedy = policy_remedy(&format!("{error:#}"));
                    passed &= finding("selected configuration", Err(error), remedy);
                    println!(
                        "SKIP executable discovery and {DNS_LABEL}: repair the selected configuration and rerun doctor."
                    );
                }
                Ok((policy, env)) => {
                    let shell = std::env::var_os("SHELL")
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "/bin/sh".into());
                    let program = program.unwrap_or(&shell);
                    passed &= check_executable(program, &paths, &env, &loaded, &policy);
                    if starts {
                        passed &= check_dns(&mut loaded, &paths);
                    } else {
                        println!(
                            "SKIP {DNS_LABEL}: the sandbox does not start; repair that first."
                        );
                    }
                }
            }
        }
    }
    Ok(passed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Distinct launch failures must not collapse to a generic installation suggestion.
    #[test]
    fn remedies_follow_the_failed_prerequisite() {
        assert!(
            startup_remedy("sandbox_apply: Operation not permitted")
                .contains("ordinary macOS terminal")
        );
        assert!(
            startup_remedy("bwrap: setting up uid map: Permission denied").contains("AppArmor")
        );
        assert!(startup_remedy("seccomp filter failed").contains("seccomp filter installation"));
        assert!(configuration_remedy("untrusted profile path /example").contains("chmod go-w"));
        assert!(configuration_remedy("inheritance cycle").contains("extends chain"));
        assert!(policy_remedy("runtime.basic required").contains("runtime.basic = true"));
    }

    /// Only a resolver error is a failure; an unusable probe tool proves nothing.
    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn lookup_probe_distinguishes_failures_from_unusable_tools() {
        let broken = if cfg!(target_os = "macos") {
            "nc: getaddrinfo: nodename nor servname provided, or not known"
        } else {
            "/usr/bin/cat: /etc/resolv.conf: Permission denied"
        };
        assert!(matches!(
            interpret_lookup(false, broken),
            Lookup::Broken(message) if message.contains(broken)
        ));
        assert!(matches!(interpret_lookup(true, ""), Lookup::Works(_)));
        let refused =
            "nc: connectx to lilbox-probe.localhost port 9 (tcp) failed: Connection refused";
        assert_eq!(
            matches!(interpret_lookup(false, refused), Lookup::Works(_)),
            cfg!(target_os = "macos")
        );
        for unusable in [
            "",
            "dyld: Library not loaded",
            "bwrap: execvp: No such file",
        ] {
            assert!(matches!(
                interpret_lookup(false, unusable),
                Lookup::Unknown(_)
            ));
        }
    }

    /// The child PATH is authoritative and non-executable files must not be selected.
    #[test]
    #[cfg(unix)]
    fn executable_lookup_uses_filtered_path_and_execute_permission() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let tool = root.path().join("fixture-tool");
        std::fs::write(&tool, "fixture only; never executed").unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o600)).unwrap();
        let paths = ContextPaths {
            home: root.path().into(),
            cwd: root.path().into(),
            config: root.path().join("config"),
            temporary: root.path().join("scratch"),
        };
        let mut env = environment::ChildEnvironment::new();
        env.insert("PATH".into(), root.path().as_os_str().into());
        assert!(locate(OsStr::new("fixture-tool"), &paths, &env).is_err());
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            locate(OsStr::new("fixture-tool"), &paths, &env).unwrap(),
            tool
        );
        env.clear();
        assert!(locate(OsStr::new("fixture-tool"), &paths, &env).is_err());
        assert_eq!(locate(tool.as_os_str(), &paths, &env).unwrap(), tool);
    }
}
