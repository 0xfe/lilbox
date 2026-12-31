//! Profile loading and diagnostics for private filesystem views.

use std::{fs, path::Path, process::Command};

/// Check with a disposable config, home, and working directory.
fn check(root: &Path, profile: &str, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_lilbox"))
        .current_dir(root)
        .env("HOME", root)
        .arg("--config-dir")
        .arg(root.join("config"))
        .args(["-p", profile])
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn private_directory_validation_and_inheritance() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let config = root.join("config");
    fs::create_dir(&config).unwrap();
    fs::create_dir(root.join("store")).unwrap();
    std::os::unix::fs::symlink("store", root.join("alias")).unwrap();
    fs::write(root.join("store/settings"), "regular").unwrap();
    fs::create_dir(root.join("store/sessions")).unwrap();
    std::os::unix::fs::symlink("settings", root.join("store/link")).unwrap();
    fs::write(config.join("base.toml"), "version=1\nmode='closed'\n[filesystem]\nprotect_credentials=false\n[runtime]\nbasic=true\n[[filesystem.private_directory]]\npath='store'\nread_only=['settings']").unwrap();
    let child = |suffix: &str| {
        fs::write(
            config.join("child.toml"),
            format!("version=1\nextends='base'\n{suffix}"),
        )
        .unwrap()
    };
    child("[[filesystem.private_directory]]\npath='store'\nread_write=['sessions']");
    let output = check(root, "child", &["profile", "show", "--origins"]);
    let report = String::from_utf8_lossy(&output.stdout);
    if cfg!(target_os = "macos") {
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("requires Linux bubblewrap"));
        return;
    }
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        report.contains("filesystem.private_directory.read_only")
            && report.contains("filesystem.private_directory.read_write")
    );
    for (suffix, error) in [
        (
            "[[filesystem.private_directory]]\npath='store'\nread_only=['../outside']",
            "single child name",
        ),
        (
            "[[filesystem.private_directory]]\npath='store'\nread_only=['missing']",
            "missing",
        ),
        (
            "[[filesystem.private_directory]]\npath='store'\nread_only=['link']",
            "regular file or directory",
        ),
        (
            "[[filesystem.private_directory]]\npath='store'\nread_write=['settings']",
            "conflicting",
        ),
        (
            "[[filesystem.private_directory]]\npath='store/sessions'",
            "overlapping",
        ),
        ("[filesystem]\nallow_read=['store/sessions']", "unlisted"),
        (
            "[filesystem]\nallow_write=['store/settings']",
            "conflicts with read_only",
        ),
        ("[filesystem]\ndeny=['store']", "covered by deny"),
        (
            "[[filesystem.private_directory]]\npath='alias/'",
            "not a symlink",
        ),
        ("[[filesystem.private_directory]]\npath='/proc'", "reserved"),
    ] {
        child(suffix);
        let out = check(root, "child", &["profile", "check"]);
        assert!(!out.status.success(), "{suffix}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains(error),
            "{suffix}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}
