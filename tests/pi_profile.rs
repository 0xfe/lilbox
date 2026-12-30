//! Portable checks of the shipped `pi` profile: what pi may change, and which
//! environment variables reach it. Real launches are covered by the host suites.

use lilbox::{
    config::{self, Network},
    environment,
    policy::ContextPaths,
    rules::Access,
};
use std::{collections::BTreeSet, ffi::OsString, fs, path::PathBuf, process::Command};

/// Files below `~/.pi/agent` that can run code the next time pi starts.
const PROTECTED: &[&str] = &[
    "bin/pi",
    "install/current-version",
    "extensions/new.ts",
    "settings.json",
    "models.json",
    "auth.json",
    "mcp.json",
];

/// Disposable launch locations with an empty configuration directory.
fn fixture() -> (tempfile::TempDir, ContextPaths) {
    let root = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(root.path()).unwrap();
    let paths = ContextPaths {
        home: base.join("home"),
        cwd: base.join("work"),
        config: base.join("config"),
        temporary: base.join("scratch"),
    };
    for directory in [&paths.home, &paths.cwd, &paths.config] {
        fs::create_dir(directory).unwrap();
    }
    (root, paths)
}

/// A sandboxed program must not be able to change what unsandboxed pi runs.
#[test]
fn pi_startup_files_are_read_only_and_state_is_writable() {
    let (_root, paths) = fixture();
    let loaded = config::load_resolved(&paths.config, "pi").unwrap();
    let policy = loaded.policy(&paths).unwrap();
    assert_eq!(loaded.chain, ["isolated", "pi"]);
    assert_eq!(policy.network, Network::Allow);
    assert!(!policy.service_ipc);
    // Linux could only open the clipboard together with all other desktop access.
    assert_eq!(policy.clipboard, cfg!(target_os = "macos"));
    let allows = |path: PathBuf, access| policy.verdict(&BTreeSet::from([path]), access).allowed;
    let agent = paths.home.join(".pi/agent");
    for name in PROTECTED {
        assert!(!allows(agent.join(name), Access::Write), "{name}");
    }
    assert!(allows(agent.join("bin/pi"), Access::Read));
    // Linux keeps separate state, so the ordinary logins are not even readable.
    let linux = cfg!(target_os = "linux");
    assert_eq!(allows(agent.join("auth.json"), Access::Read), !linux);
    let sessions = if linux {
        paths.home.join(".pi/lilbox/sessions/a.jsonl")
    } else {
        agent.join("sessions/a.jsonl")
    };
    assert!(allows(sessions, Access::Write));
}

/// Provider keys pass by name; an unrelated exported key must not.
#[test]
fn only_named_provider_keys_reach_pi() {
    let (_root, paths) = fixture();
    let profile = config::load(&paths.config, "pi").unwrap();
    assert!(
        !profile
            .environment
            .keep
            .iter()
            .any(|p| p.contains('*') && p.contains("KEY"))
    );
    let parent = ["ANTHROPIC_API_KEY", "HF_TOKEN", "UNRELATED_API_KEY"]
        .map(|name| (OsString::from(name), OsString::from("fake")));
    let child = environment::build(&profile, &paths, parent).unwrap();
    assert!(child.contains_key(&OsString::from("ANTHROPIC_API_KEY")));
    assert!(child.contains_key(&OsString::from("HF_TOKEN")));
    assert!(!child.contains_key(&OsString::from("UNRELATED_API_KEY")));
}

/// The two platform files differ in state handling only, not in what they pass.
#[test]
fn platform_files_keep_the_same_variables() {
    let keep = |platform: &str| {
        let path = format!("{}/profiles/{platform}/pi.toml", env!("CARGO_MANIFEST_DIR"));
        let value: toml::Value = toml::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        value["environment"]["keep"].clone()
    };
    assert_eq!(keep("macos"), keep("linux"));
}

/// The embedded profile needs no installed files and has no precedence warnings.
/// Linux also warns about absent denies, which depend on the host's files.
#[test]
fn embedded_profile_passes_check() {
    let (_root, paths) = fixture();
    let output = Command::new(env!("CARGO_BIN_EXE_lilbox"))
        .env_clear()
        .env("HOME", &paths.home)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&paths.cwd)
        .arg("--config-dir")
        .arg(&paths.config)
        .args(["-p", "pi", "check"])
        .args(cfg!(target_os = "macos").then_some("--strict"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("0 error(s)"), "{text}");
}
