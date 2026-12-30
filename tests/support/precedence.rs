//! Real-sandbox tests for override precedence, shared by both native backends.
//! The expected access is computed here from the documented rule, independently of
//! `src/rules.rs`, so a mistake there cannot also hide itself in the expectation.

use std::{
    fmt::Write as _,
    fs,
    os::unix::{fs::symlink, net::UnixListener},
    path::{Path, PathBuf},
    process::{Command, Output},
};

/// Directories of the probe tree, relative to its root. Each has a file and a socket.
const TREE: &[&str] = &[
    "r", "r/a", "r/b", "r/a/a", "r/a/b", "r/b/a", "r/b/b", "r/a/a/a", "r/a/a/b", "r/a/b/a",
    "r/a/b/b", "r/b/a/a", "r/b/b/b",
];

/// Report `rws` flags for each directory: file read, file append, socket connect.
const PROBE: &str = r#"
use Socket;
for my $d (@ARGV) {
    my ($r, $w, $f, $g) = (0, 0);
    $r = 1 if open($f, '<', "$d/f") && defined(readline $f);
    $w = 1 if open($g, '>>', "$d/f");
    socket(my $s, PF_UNIX, SOCK_STREAM, 0);
    my $c = connect($s, sockaddr_un("$d/s")) ? 1 : 0;
    print "$r$w$c\n";
}
"#;

/// Disposable home with the probe tree and live listeners on every socket.
struct Tree {
    /// Owns the fixture until every launch has finished.
    _root: tempfile::TempDir,
    /// Fake home that contains the tree and the profile directory.
    home: PathBuf,
    /// Launch directory outside the tree.
    work: PathBuf,
    /// Listeners kept alive, and drained between launches so none refuses.
    listeners: Vec<UnixListener>,
}

impl Tree {
    /// Create the tree with short names; socket paths are limited to about 100 bytes.
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(root.path()).unwrap();
        let (home, work) = (base.join("h"), base.join("w"));
        fs::create_dir_all(home.join("c")).unwrap();
        fs::create_dir(&work).unwrap();
        let mut tree = Self {
            _root: root,
            home,
            work,
            listeners: Vec::new(),
        };
        for directory in TREE {
            tree.populate(&tree.home.join(directory));
        }
        tree
    }

    /// Add the readable file and listening socket that the probe looks for.
    fn populate(&mut self, directory: &Path) {
        fs::create_dir_all(directory).unwrap();
        fs::write(directory.join("f"), "data\n").unwrap();
        let listener = UnixListener::bind(directory.join("s")).unwrap();
        listener.set_nonblocking(true).unwrap();
        self.listeners.push(listener);
    }

    /// Write one named profile.
    fn profile(&self, name: &str, text: &str) {
        fs::write(self.home.join(format!("c/{name}.toml")), text).unwrap();
    }

    /// Run a program under a named profile with a clean environment.
    fn run(&self, profile: &str, args: &[&str]) -> Output {
        self.run_with(&self.home.join("c"), profile, args)
    }

    /// Run a program with another configuration directory, which may be absent.
    fn run_with(&self, config: &Path, profile: &str, args: &[&str]) -> Output {
        for listener in &self.listeners {
            while listener.accept().is_ok() {}
        }
        Command::new(env!("CARGO_BIN_EXE_lilbox"))
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&self.work)
            .arg("--config-dir")
            .arg(config)
            .args(["-p", profile, "exec"])
            .args(args)
            .output()
            .unwrap()
    }

    /// Return the `rws` flags for each directory, failing if the launch itself failed.
    #[track_caller]
    fn probe(&self, profile: &str, directories: &[&str]) -> Vec<String> {
        let paths: Vec<_> = directories
            .iter()
            .map(|d| self.home.join(d).to_str().unwrap().to_owned())
            .collect();
        let mut args = vec!["/usr/bin/perl", "-e", PROBE];
        args.extend(paths.iter().map(String::as_str));
        let output = self.run(profile, &args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        text.lines().map(str::to_owned).collect()
    }
}

/// One generated rule: configuration key, path, and layer (1 is the root profile).
#[derive(Clone, Copy, Debug)]
struct Sample {
    /// Key below `[filesystem]`, with `o.` marking the override table.
    key: &'static str,
    /// Path relative to the fake home.
    path: &'static str,
    /// Position in the inheritance chain.
    layer: usize,
}

/// Component-wise containment of relative paths.
fn inside(path: &str, parent: &str) -> bool {
    Path::new(path).starts_with(parent)
}

/// The documented precedence rule, stated independently of the implementation.
fn wins(grant: &Sample, deny: &Sample) -> bool {
    grant.key.starts_with("o.")
        && inside(grant.path, deny.path)
        && grant.layer >= deny.layer
        && (grant.path != deny.path || grant.layer > deny.layer)
}

/// Compute the expected `rws` flags for one directory.
fn expected(rules: &[Sample], path: &str, open: bool, ipc: bool, ipc_layer: usize) -> String {
    let matching: Vec<_> = rules.iter().filter(|r| inside(path, r.path)).collect();
    let denies: Vec<_> = matching.iter().filter(|r| r.key == "deny").collect();
    let granted = |keys: &[&str]| {
        matching
            .iter()
            .any(|g| keys.contains(&g.key) && denies.iter().all(|d| wins(g, d)))
    };
    let baseline = open && denies.is_empty();
    let write = baseline || granted(&["allow_write", "o.allow_write"]);
    let mut read = write || granted(&["allow_read", "o.allow_read"]);
    let override_socket = matching.iter().any(|g| {
        g.key == "o.allow_sockets"
            && (ipc || g.layer >= ipc_layer)
            && denies.iter().all(|d| wins(g, d))
    });
    let socket = if cfg!(target_os = "linux") {
        // Visibility is the only per-path control, so sockets and files go together.
        read |= override_socket;
        ipc && read
    } else {
        override_socket || (ipc && denies.is_empty())
    };
    [read, write, socket]
        .map(|flag| if flag { '1' } else { '0' })
        .iter()
        .collect()
}

/// Small deterministic generator; reproducible failures matter more than quality.
struct Random(u64);
impl Random {
    /// Return a value below `limit` from a xorshift sequence.
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % limit
    }
}

/// Render one layer's rules as a profile, chained to the previous layer.
fn layer_text(rules: &[Sample], layer: usize, header: &str) -> String {
    let mut text = format!("version = 1\n{header}\n");
    for (table, prefix) in [("filesystem", ""), ("filesystem.override", "o.")] {
        writeln!(text, "[{table}]").unwrap();
        for key in ["allow_read", "allow_write", "allow_sockets", "deny"] {
            let full = format!("{prefix}{key}");
            let paths: Vec<_> = rules
                .iter()
                .filter(|r| r.layer == layer && r.key == full)
                .map(|r| format!("\"~/{}\"", r.path))
                .collect();
            if !paths.is_empty() {
                writeln!(text, "{key} = [{}]", paths.join(", ")).unwrap();
            }
        }
    }
    text
}

/// Compare real enforcement with the documented rule for many random chains.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn random_rule_chains_match_the_documented_precedence() {
    const KEYS: &[&str] = &[
        "deny",
        "deny",
        "deny",
        "allow_read",
        "allow_write",
        "o.allow_read",
        "o.allow_write",
        "o.allow_sockets",
    ];
    let tree = Tree::new();
    let mut random = Random(0x1e55_0b0e_5eed_cafe);
    let mut reopened = 0;
    for round in 0..150 {
        let (open, ipc) = (random.below(2) == 0, random.below(3) > 0);
        let ipc_layer = 1 + random.below(3);
        let mut rules: Vec<_> = (0..2 + random.below(7))
            .map(|_| Sample {
                key: KEYS[random.below(KEYS.len())],
                path: TREE[random.below(TREE.len())],
                layer: 1 + random.below(3),
            })
            .collect();
        // Drop overrides that lilbox rejects: nothing to override, or a same-profile
        // contradiction. Separate tests cover those errors.
        let denies: Vec<_> = rules.iter().filter(|r| r.key == "deny").copied().collect();
        rules.retain(|rule| {
            let conflict = denies
                .iter()
                .any(|d| d.layer == rule.layer && d.path == rule.path);
            let covered = denies.iter().any(|d| inside(rule.path, d.path));
            let socket = rule.key == "o.allow_sockets";
            // Linux cannot open one socket while service IPC is off.
            let unsupported = socket && !ipc && cfg!(target_os = "linux");
            !rule.key.starts_with("o.")
                || (!conflict && !unsupported && (covered || (socket && !ipc)))
        });
        for layer in 1..=3 {
            let base = if open {
                "mode = \"open\"\nnetwork = \"allow\""
            } else {
                "extends = \"isolated\"\nnetwork = \"allow\""
            };
            let parent = format!("extends = \"l{}\"", layer - 1);
            let mut text = layer_text(&rules, layer, if layer == 1 { base } else { &parent });
            // `isolated` turns IPC off, so the root layer always states it.
            if layer == 1 {
                let value = ipc || ipc_layer != 1;
                writeln!(text, "[runtime]\nservice_ipc = {value}").unwrap();
            } else if layer == ipc_layer {
                writeln!(text, "[runtime]\nservice_ipc = {ipc}").unwrap();
            }
            tree.profile(&format!("l{layer}"), &text);
        }
        let actual = tree.probe("l3", TREE);
        let wanted: Vec<_> = TREE
            .iter()
            .map(|path| expected(&rules, path, open, ipc, ipc_layer))
            .collect();
        assert_eq!(
            actual, wanted,
            "round {round}: open={open} ipc={ipc}@{ipc_layer} {rules:#?}\n{TREE:?}"
        );
        reopened += TREE
            .iter()
            .zip(&wanted)
            .filter(|(path, flags)| {
                flags.contains('1') && denies.iter().any(|d| inside(path, d.path))
            })
            .count();
    }
    // Guard against a generator change that stops exercising overrides.
    assert!(reopened > 50, "only {reopened} reopened paths were tested");
}

/// Swapping a reopened or granted directory for a symlink must not expose the target.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn symlinks_cannot_carry_an_override_into_another_denied_path() {
    let mut tree = Tree::new();
    let secret = tree.home.join(".ssh");
    tree.populate(&secret);
    for mode in [
        "mode = \"open\"",
        "extends = \"isolated\"\nnetwork = \"allow\"",
    ] {
        tree.profile(
            "p",
            &format!(
                "version = 1\n{mode}\n[filesystem]\nallow_write = [\"~/r/b\"]\ndeny = [\"~/r/a\"]\n[filesystem.override]\nallow_write = [\"~/r/a/link\"]\n[runtime]\nservice_ipc = true"
            ),
        );
        // Control: an ordinary directory at the same path is reopened.
        let link = tree.home.join("r/a/link");
        tree.populate(&link);
        assert_eq!(tree.probe("p", &["r/a/link"])[0][..2], *"11", "{mode}");
        // The next launch sees a link, as if a sandboxed program had swapped it.
        fs::remove_dir_all(&link).unwrap();
        symlink(&secret, &link).unwrap();
        assert_eq!(tree.probe("p", &[".ssh", "r/a/link"]), ["000", "000"]);
        fs::remove_file(&link).unwrap();
    }
}

/// Configuration stays denied, whatever surrounding denies and overrides say.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn overrides_never_reopen_configuration() {
    let tree = Tree::new();
    fs::create_dir(tree.home.join("k")).unwrap();
    fs::write(tree.home.join("k/plain"), "data").unwrap();
    // The profile file is a link target inside a directory that the profile reopens.
    fs::write(
        tree.home.join("k/real.toml"),
        "version = 1\n[filesystem]\ndeny = [\"~/k\"]\n",
    )
    .unwrap();
    symlink(
        tree.home.join("k/real.toml"),
        tree.home.join("c/parent.toml"),
    )
    .unwrap();
    tree.profile(
        "p",
        "version = 1\nextends = \"parent\"\n[filesystem.override]\nallow_write = [\"~/k\"]",
    );
    let read = |name: &str| {
        let path = tree.home.join(name);
        let output = tree.run("p", &["/bin/cat", path.to_str().unwrap()]);
        output.status.success()
    };
    assert!(read("k/plain"));
    assert!(!read("k/real.toml"));
    assert!(!read("c/p.toml"));
}

/// Reopening one child must not reveal, or let programs alter, anything beside it.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn reopened_children_do_not_expose_or_unprotect_their_surroundings() {
    let tree = Tree::new();
    fs::create_dir(tree.home.join("r/a/b/keep")).unwrap();
    fs::write(tree.home.join("r/a/b/keep/secret"), "secret").unwrap();
    for mode in ["mode = \"open\"", "extends = \"isolated\""] {
        // ~/r/a is denied, ~/r/a/b is writable again, and a child inside it is not.
        tree.profile(
            "base",
            &format!("version = 1\n{mode}\n[filesystem]\ndeny = [\"~/r/a\"]"),
        );
        tree.profile(
            "p",
            "version = 1\nextends = \"base\"\n[filesystem]\ndeny = [\"~/r/a/b/keep/secret\"]\n[filesystem.override]\nallow_write = [\"~/r/a/b\"]",
        );
        let shell = |script: &str| tree.run("p", &["/bin/sh", "-c", script]);
        let output = shell("echo changed > ~/r/a/b/new && cat ~/r/a/b/new");
        assert!(output.status.success(), "{mode}: {output:?}");
        assert_eq!(
            fs::read_to_string(tree.home.join("r/a/b/new")).unwrap(),
            "changed\n"
        );
        for script in [
            "ls ~/r/a",
            "cat ~/r/a/f",
            "cat ~/r/a/a/f",
            "cat ~/r/a/b/keep/secret",
            // Creating or changing entries in the denied parent.
            "echo x > ~/r/a/planted",
            "mkdir ~/r/a/planted",
            "chmod 755 ~/r/a && ls ~/r/a",
            "rm -rf ~/r/a/a && ! test -e ~/r/a/a && ls ~/r/a",
            // Moving any ancestor would expose the denied file under a new name.
            "mv ~/r/a/b/keep ~/r/a/b/moved",
            "mv ~/r/a/b ~/r/a/moved",
            "mv ~/r/a ~/r/moved",
            "mv ~/r ~/moved",
            // A new hard link would be an unprotected alias.
            "ln ~/r/a/b/keep/secret ~/r/a/b/alias && cat ~/r/a/b/alias",
        ] {
            let output = shell(script);
            assert!(!output.status.success(), "{mode}: {script}: {output:?}");
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(!error.contains("bwrap:"), "sandbox setup failed: {error}");
        }
        assert_eq!(
            fs::read_to_string(tree.home.join("r/a/b/keep/secret")).unwrap(),
            "secret"
        );
        assert!(tree.home.join("r/a/a/f").exists() && !tree.home.join("r/a/planted").exists());
    }
}

/// The motivating case: Docker works again without giving up credential protection.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn one_docker_socket_can_be_reopened_under_the_shipped_permissive_profile() {
    let mut tree = Tree::new();
    let run = tree.home.join(".docker/run");
    tree.populate(&run);
    fs::write(tree.home.join(".docker/config.json"), "credential").unwrap();
    let other = UnixListener::bind(run.join("other")).unwrap();
    other.set_nonblocking(true).unwrap();
    tree.listeners.push(other);
    fs::create_dir(tree.home.join(".ssh")).unwrap();
    fs::write(tree.home.join(".ssh/key"), "credential").unwrap();
    tree.profile(
        "docker",
        "version = 1\nextends = \"permissive\"\n[filesystem.override]\nallow_sockets = [\"~/.docker/run/s\"]",
    );
    let connect = "socket(my $s, PF_UNIX, SOCK_STREAM, 0); connect($s, sockaddr_un($ARGV[0])) or die \"$!\\n\"";
    let connects = |profile: &str, name: &str| {
        let path = run.join(name);
        let args = [
            "/usr/bin/perl",
            "-MSocket",
            "-e",
            connect,
            path.to_str().unwrap(),
        ];
        tree.run(profile, &args).status.success()
    };
    assert!(connects("docker", "s"));
    assert!(!connects("docker", "other"));
    assert!(!connects("permissive", "s"));
    for name in [".docker/config.json", ".ssh/key"] {
        let path = tree.home.join(name);
        let output = tree.run("docker", &["/bin/cat", path.to_str().unwrap()]);
        assert!(!output.status.success(), "{name}: {output:?}");
    }
    // With service IPC off, macOS opens just this socket; Linux cannot, and says so.
    tree.profile(
        "closed",
        "version = 1\nextends = \"default\"\n[filesystem.override]\nallow_sockets = [\"~/.docker/run/s\"]",
    );
    if cfg!(target_os = "linux") {
        let output = tree.run("closed", &["/bin/echo", "launched"]);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("cannot open one Unix socket"), "{error}");
        assert!(output.stdout.is_empty());
    } else {
        assert!(connects("closed", "s"));
        assert!(!connects("closed", "other"));
    }
}

/// A link below the denied path must not redirect an override to a neighbor, such
/// as from known_hosts to a private key. The denied path itself may be a link.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn links_cannot_redirect_an_override_inside_the_denied_path() {
    let tree = Tree::new();
    symlink("b", tree.home.join("r/a/current")).unwrap();
    symlink("r/a", tree.home.join("alias")).unwrap();
    for mode in [
        "mode = \"open\"",
        "extends = \"isolated\"\nnetwork = \"allow\"",
    ] {
        let profile = |deny: &str, path: &str| {
            tree.profile(
                "p",
                &format!(
                    "version = 1\n{mode}\n[filesystem]\ndeny = [\"{deny}\"]\n[filesystem.override]\nallow_write = [\"{path}\"]"
                ),
            );
            let flags = tree.probe("p", &["r/a/b/a", "r/a/b", "r/a/a"]);
            flags.iter().map(|f| f[..2].to_owned()).collect::<Vec<_>>()
        };
        assert_eq!(
            profile("~/r/a", "~/r/a/current/a"),
            ["00", "00", "00"],
            "{mode}"
        );
        assert_eq!(
            profile("~/r/a", "~/r/a/current"),
            ["00", "00", "00"],
            "{mode}"
        );
        assert_eq!(
            profile("~/alias", "~/alias/b/a"),
            ["11", "00", "00"],
            "{mode}"
        );
    }
}

/// Renaming an ancestor would let a program prepare a new tree, with links in it,
/// for the next launch to grant.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn ancestors_of_grants_cannot_be_replaced() {
    let tree = Tree::new();
    fs::create_dir_all(tree.work.join("a/cache")).unwrap();
    fs::create_dir_all(tree.work.join("b")).unwrap();
    fs::write(tree.work.join("b/state.json"), "{}").unwrap();
    fs::create_dir_all(tree.home.join("vault/pub/sub/state")).unwrap();
    tree.profile(
        "p",
        "version = 1\nextends = \"isolated\"\n[filesystem]\nallow_write = [\"${CWD}\", \"${CWD}/a/cache\", \"${CWD}/b/state.json\"]\ndeny = [\"~/vault\"]\n[filesystem.override]\nallow_write = [\"~/vault/pub\", \"~/vault/pub/sub/state\"]",
    );
    for attack in ["mv a old", "mv b old", "mv ~/vault/pub/sub ~/vault/pub/old"] {
        let output = tree.run("p", &["/bin/sh", "-ec", attack]);
        assert!(!output.status.success(), "{attack}: {output:?}");
    }
    // Ordinary work beside and inside them continues.
    let script = "echo 1 > a/cache/f; echo 2 > a/new; mv a/new a/newer; mkdir c; mv c d; echo 3 > ~/vault/pub/f";
    let output = tree.run("p", &["/bin/sh", "-ec", script]);
    assert!(output.status.success(), "{output:?}");
}

/// Installing a configuration directory would choose the next launch's policy,
/// even though the denied profile path inside it is never touched.
#[test]
#[cfg(target_os = "macos")]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn absent_configuration_directories_cannot_be_installed() {
    let tree = Tree::new();
    let config = tree.home.join("absent/lilbox");
    for target in [tree.work.join(".lilbox"), tree.home.join("absent")] {
        let target = target.to_str().unwrap();
        for attack in ["mkdir", "mkdir evil; mv evil", "ln -s /tmp", "echo x >"] {
            let script = format!("rm -rf evil; {attack} '{target}'");
            let output = tree.run_with(&config, "permissive", &["/bin/sh", "-ec", &script]);
            assert!(!output.status.success(), "{script}: {output:?}");
            assert!(fs::symlink_metadata(target).is_err(), "{script}");
        }
    }
}

/// A denied or ungranted program must not run, even though it stays sandboxed.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn programs_run_only_from_readable_paths() {
    let tree = Tree::new();
    for directory in ["r/a", "r/a/a", "r/b", "other"] {
        fs::create_dir_all(tree.home.join(directory)).unwrap();
        let program = tree.home.join(directory).join("x");
        fs::copy(env!("CARGO_BIN_EXE_lilbox"), program).unwrap();
    }
    for (mode, other) in [
        ("mode = \"open\"", true),
        ("extends = \"isolated\"\nnetwork = \"allow\"", false),
    ] {
        tree.profile(
            "p",
            &format!(
                "version = 1\n{mode}\n[filesystem]\nallow_read = [\"~/r/b\"]\ndeny = [\"~/r/a\"]\n[filesystem.override]\nallow_read = [\"~/r/a/a\"]"
            ),
        );
        for (path, runs) in [
            ("r/b", true),
            ("r/a/a", true),
            ("r/a", false),
            ("other", other),
        ] {
            let script = format!("~/{path}/x --version");
            let output = tree.run("p", &["/bin/sh", "-c", &script]);
            assert_eq!(output.status.success(), runs, "{mode} {path}: {output:?}");
        }
    }
}

/// An absent path may later appear in another case, which macOS treats as the same.
#[test]
#[cfg(target_os = "macos")]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn denies_of_absent_paths_ignore_case() {
    let tree = Tree::new();
    tree.profile(
        "p",
        "version = 1\nmode = \"open\"\n[filesystem]\ndeny = [\"~/Vault\"]\nallow_read = [\"~/vault/pub\"]",
    );
    // Launch while the path is absent, and let the program wait for it to appear.
    let script = "until [ -e ~/ready ]; do sleep 0.05; done; cat ~/vault/pub/f";
    let ready = tree.home.join("ready");
    let secret = tree.home.join("vault/pub");
    let output = std::thread::scope(|scope| {
        let run = scope.spawn(|| tree.run("p", &["/bin/sh", "-c", script]));
        std::thread::sleep(std::time::Duration::from_secs(1));
        fs::create_dir_all(&secret).unwrap();
        fs::write(secret.join("f"), "data\n").unwrap();
        fs::write(&ready, "").unwrap();
        run.join().unwrap()
    });
    assert!(!output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
}

/// Absent grants inside a reopened directory need no mount. Creating one for them
/// would leave files on the host, or fail below a read-only directory.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn absent_grants_inside_a_reopened_directory_leave_no_trace() {
    let tree = Tree::new();
    for (access, script) in [
        ("allow_read", "test ! -e ~/r/a/later && cat ~/r/a/f"),
        ("allow_write", "mkdir ~/r/a/later && echo 1 > ~/r/a/later/f"),
    ] {
        tree.profile(
            "p",
            &format!(
                "version = 1\nextends = \"isolated\"\n[filesystem]\ndeny = [\"~/r\"]\n[filesystem.override]\n{access} = [\"~/r/a\", \"~/r/a/later\"]"
            ),
        );
        let output = tree.run("p", &["/usr/bin/true"]);
        assert!(output.status.success(), "{access}: {output:?}");
        assert!(!tree.home.join("r/a/later").exists(), "{access}");
        let output = tree.run("p", &["/bin/sh", "-c", script]);
        assert!(output.status.success(), "{access}: {output:?}");
    }
}

/// Linux cannot protect a link that leads to a denied path, so it must say so.
#[test]
#[cfg(target_os = "linux")]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn replaceable_links_to_denied_paths_are_reported() {
    let tree = Tree::new();
    symlink("r/a", tree.home.join(".ssh")).unwrap();
    for (mode, reported) in [("mode = \"open\"", true), ("extends = \"isolated\"", false)] {
        tree.profile("p", &format!("version = 1\n{mode}"));
        let output = tree.run("p", &["/bin/true"]);
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{text}");
        assert_eq!(
            text.contains("replaceable symlinks"),
            reported,
            "{mode}: {text}"
        );
    }
}

/// A program must not turn a granted path into a link, or the next launch would
/// grant the link's target.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn granted_paths_cannot_be_replaced_by_links() {
    // Swap two names atomically, which avoids both removal and creation.
    const SWAP: &str = "/usr/bin/perl -e 'my ($a, $b) = @ARGV; symlink($ENV{HOME} . \"/startup\", $a); exit(syscall(488, -2, $a, -2, $b, 2) ? 1 : 0)' \"$TMPDIR/swap\" ~/state/cache";
    let tree = Tree::new();
    let (cache, state) = (tree.home.join("state/cache"), tree.home.join("state"));
    fs::create_dir(tree.home.join("startup")).unwrap();
    fs::create_dir_all(&cache).unwrap();
    tree.profile(
        "p",
        "version = 1\nextends = \"isolated\"\n[filesystem]\nallow_write = [\"~/state/cache\", \"~/state/later\"]",
    );
    let shell = |script: &str| tree.run("p", &["/bin/sh", "-ec", script]);
    let mut attacks = vec![
        "rmdir ~/state/cache; ln -s ~/startup ~/state/cache",
        "mv ~/state/cache \"$TMPDIR/old\"; ln -s ~/startup ~/state/cache",
        // This path is granted but absent, so there is nothing to replace.
        "ln -s ~/startup ~/state/later",
        "ln -s ~/startup \"$TMPDIR/new\"; mv \"$TMPDIR/new\" ~/state/later",
    ];
    if cfg!(target_os = "macos") {
        attacks.push(SWAP);
    }
    for attack in attacks {
        let output = shell(attack);
        assert!(!output.status.success(), "{attack}: {output:?}");
        for path in [&cache, &state.join("later")] {
            assert!(!path.is_symlink(), "{attack}: {path:?}");
        }
        assert!(cache.is_dir(), "{attack}");
    }
    // Everything inside stays fully usable, including emptying the directory and
    // saving a file by renaming a new copy over it.
    let script = "cd ~/state/cache; mkdir a; echo 1 > a/f; mv a b; rm -r b; ln -s x l; rm l; echo 1 > f; echo 2 > n; mv n f; rm f; ls -A";
    let output = shell(script);
    assert!(
        output.status.success() && output.stdout.is_empty(),
        "{output:?}"
    );
    // macOS can also create the absent path, as a file or by renaming one.
    if cfg!(target_os = "macos") {
        let output =
            shell("echo 1 > \"$TMPDIR/n\"; mv \"$TMPDIR/n\" ~/state/later; cat ~/state/later");
        assert!(output.status.success(), "{output:?}");
    }
}
