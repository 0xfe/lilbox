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
        for listener in &self.listeners {
            while listener.accept().is_ok() {}
        }
        Command::new(env!("CARGO_BIN_EXE_lilbox"))
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&self.work)
            .arg("--config-dir")
            .arg(self.home.join("c"))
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
