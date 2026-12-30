//! Actual host doctor probe, shared by the native ignored enforcement suites.
use std::{fs, process::Command};

/// Exercise real startup, executable discovery, diagnostics and quiet launch output.
#[test]
#[ignore = "requires host sandbox startup"]
fn doctor_checks_host_and_reports_executable_and_trust_failures() {
    let root = tempfile::tempdir().unwrap();
    let command = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lilbox"));
        command
            .env_clear()
            .env("HOME", root.path())
            .env("NO_COLOR", "1")
            .current_dir(root.path())
            .arg("--config-dir")
            .arg(root.path().join("config"));
        command
    };
    let result = command()
        .args(["doctor", "/usr/bin/true"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let text = String::from_utf8_lossy(&result.stdout);
    assert!(text.contains("PASS sandbox startup") && text.contains("PASS executable discovery"));
    // The embedded default is online, so the lookup check runs without being asked.
    // Hosts that cannot answer the test name skip it; the next test covers both cases.
    assert!(
        text.contains("PASS DNS") || text.contains("SKIP DNS"),
        "{text}"
    );
    assert_eq!(
        fs::read_dir(root.path()).unwrap().count(),
        0,
        "doctor must not create scratch or configuration"
    );
    let result = command()
        .args(["doctor", "lilbox-missing-test-executable"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stdout).contains("Remedy: Install the named program"));
    let result = command().args(["exec", "/usr/bin/true"]).output().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert!(!String::from_utf8_lossy(&result.stderr).contains("Tell your coding agent"));
    fs::create_dir(root.path().join("config")).unwrap();
    fs::write(root.path().join("config/default.toml"), "version=1").unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(
        root.path().join("config/default.toml"),
        fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    let result = command().arg("doctor").output().unwrap();
    assert!(!result.status.success());
    let text = String::from_utf8_lossy(&result.stdout);
    assert!(text.contains("PASS sandbox startup") && text.contains("FAIL configuration trust"));
    assert!(text.contains("chmod go-w"));
}

/// The lookup check judges the selected profile: it finds a blocked resolver, skips
/// what it cannot test, and leaves the project untouched.
#[test]
#[ignore = "requires host sandbox startup"]
fn doctor_checks_name_lookup_inside_the_selected_profile() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(root.path()).unwrap();
    let (config, project) = (base.join("config"), base.join("project"));
    // Launches use an existing .lilbox for scratch; doctor must not.
    fs::create_dir_all(project.join(".lilbox")).unwrap();
    fs::create_dir(&config).unwrap();
    // This program would leave a marker if doctor ran it.
    let tool = project.join("tool");
    fs::write(&tool, "#!/bin/sh\necho ran > MUST_NOT_EXIST\n").unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
    let resolver = if cfg!(target_os = "macos") {
        "/private/var/run/mDNSResponder"
    } else {
        "/etc/resolv.conf"
    };
    // macOS 15 does not resolve the test name at all, which must not look like a fault.
    let answered = !cfg!(target_os = "macos")
        || std::net::ToSocketAddrs::to_socket_addrs(&("lilbox-probe.localhost", 9)).is_ok();
    let works = if answered { "PASS DNS" } else { "SKIP DNS" };
    let blocked = format!("[filesystem]\ndeny = [\"{resolver}\"]");
    for (name, body, succeeds, expected) in [
        ("online", "extends = \"default\"", true, works),
        ("open", "mode = \"open\"", true, works),
        ("offline", "extends = \"isolated\"", true, "is offline"),
        (
            "blocked",
            &format!("extends = \"default\"\n{blocked}"),
            false,
            "FAIL DNS",
        ),
        (
            "blocked-open",
            &format!("mode = \"open\"\n{blocked}"),
            false,
            "FAIL DNS",
        ),
        // Closed and online, but without the directory that holds the probe tool.
        (
            "toolless",
            "mode = \"closed\"\nnetwork = \"allow\"\n[filesystem]\nallow_read = [\"${CWD}\"]\n[runtime]\nbasic = true",
            true,
            "cannot run /usr/bin/",
        ),
    ] {
        fs::write(
            config.join(format!("{name}.toml")),
            format!("version = 1\n{body}"),
        )
        .unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_lilbox"))
            .env_clear()
            .env("HOME", &base)
            .env("NO_COLOR", "1")
            .current_dir(&project)
            .arg("--config-dir")
            .arg(&config)
            .args(["-p", name, "doctor"])
            .arg(&tool)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.success(), succeeds, "{name}: {text}");
        let line = text.lines().find(|line| line.contains(" DNS")).unwrap();
        assert!(line.contains(expected), "{name}: {text}");
        if expected == "FAIL DNS" {
            // The failure names the responsible rule, not only the symptom.
            assert!(line.contains(&format!("denied by filesystem.deny {resolver}")));
            assert!(line.contains(&format!("[{name}]")), "{line}");
        } else if expected != "PASS DNS" {
            assert!(line.starts_with("SKIP DNS"), "{line}");
        }
    }
    assert!(!project.join("MUST_NOT_EXIST").exists());
    assert_eq!(fs::read_dir(project.join(".lilbox")).unwrap().count(), 0);
    assert!(!base.join(".cache").exists());
}
