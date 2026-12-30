//! Linux tests for the gate that opens selected Unix sockets while all others stay
//! blocked. The programs inside try to misuse the gate, not only to use it.

use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::symlink, net::UnixListener},
    path::PathBuf,
    process::{Command, Output, Stdio},
};

/// Disposable home with one allowed and several forbidden sockets.
struct Host {
    /// Owns the fixture until every launch has finished.
    _root: tempfile::TempDir,
    /// Fake home that contains the sockets and the profile directory.
    home: PathBuf,
}

/// Python helpers: `reach` connects and expects the server's greeting.
const PRELUDE: &str = r#"
import array, errno, os, socket, sys, threading
U = socket.AF_UNIX
def reach(path, kind=socket.SOCK_STREAM):
    s = socket.socket(U, kind)
    s.connect(path)
    s.sendall(b"ping")
    return s.recv(9).decode()
def refused(action):
    try:
        action()
    except OSError as error:
        return error.errno in (errno.EPERM, errno.EISCONN)
    return False
"#;

impl Host {
    /// Create sockets that answer `NAME` to every client.
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(root.path()).unwrap();
        for directory in ["c", "w", "run"] {
            fs::create_dir(home.join(directory)).unwrap();
        }
        let host = Self { _root: root, home };
        host.serve("run/allowed", "allowed");
        host.serve("run/other", "other");
        host.serve("w/visible", "visible");
        fs::write(
            host.home.join("c/p.toml"),
            "version = 1\nextends = \"default\"\n[filesystem.override]\nallow_sockets = [\"~/run/allowed\", \"~/run/later\", \"${CWD}/open\"]",
        )
        .unwrap();
        fs::create_dir(host.home.join("w/open")).unwrap();
        host
    }

    /// Accept clients in the background for the rest of the test process.
    fn serve(&self, path: &str, name: &'static str) {
        let listener = UnixListener::bind(self.home.join(path)).unwrap();
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let mut client = client.unwrap();
                std::thread::spawn(move || {
                    let mut request = [0; 4];
                    if client.read_exact(&mut request).is_ok() {
                        let _ = client.write_all(name.as_bytes());
                    }
                });
            }
        });
    }

    /// Prepare a launch under the profile that opens the selected sockets.
    fn command(&self, program: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lilbox"));
        command
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", "/usr/bin:/bin")
            .current_dir(self.home.join("w"))
            .arg("--config-dir")
            .arg(self.home.join("c"))
            .args(["-p", "p", "exec"])
            .args(program);
        command
    }

    /// Run Python code after the prelude and return its output.
    fn python(&self, code: &str) -> Output {
        let code = format!("{PRELUDE}\n{code}");
        self.command(&["/usr/bin/python3", "-c", &code])
            .output()
            .unwrap()
    }

    /// Run Python code that must succeed and print exactly this.
    #[track_caller]
    fn prints(&self, code: &str, expected: &str) {
        let output = self.python(code);
        let text = String::from_utf8_lossy(&output.stdout);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{code}\n{error}");
        assert_eq!(text.trim(), expected, "{code}\n{error}");
    }
}

/// Selected sockets work in the ways that real clients use them.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn selected_sockets_work_like_ordinary_ones() {
    let host = Host::new();
    host.prints(
        "print(reach(os.environ['HOME'] + '/run/allowed'))",
        "allowed",
    );
    host.prints(
        "os.chdir(os.environ['HOME'] + '/run'); print(reach('allowed'))",
        "allowed",
    );
    // Descriptor flags survive, and other networking continues.
    host.prints(
        r#"
import fcntl
path = os.environ['HOME'] + '/run/allowed'
for kind in (0, socket.SOCK_NONBLOCK):
    s = socket.socket(U, socket.SOCK_STREAM | kind)
    before = fcntl.fcntl(s, fcntl.F_GETFL), fcntl.fcntl(s, fcntl.F_GETFD)
    s.connect(path)
    assert before == (fcntl.fcntl(s, fcntl.F_GETFL), fcntl.fcntl(s, fcntl.F_GETFD))
server = socket.create_server(('127.0.0.1', 0))
socket.create_connection(server.getsockname()).close()
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.connect(server.getsockname())
udp.connect(server.getsockname())
print('ok')"#,
        "ok",
    );
    // Many threads and child processes share one gate.
    host.prints(
        r#"
path = os.environ['HOME'] + '/run/allowed'
found = []
def work():
    for _ in range(50): found.append(reach(path))
threads = [threading.Thread(target=work) for _ in range(8)]
[t.start() for t in threads]; [t.join() for t in threads]
if os.fork() == 0:
    os._exit(0 if reach(path) == 'allowed' else 1)
print(len(found), set(found), os.wait()[1])"#,
        "400 {'allowed'} 0",
    );
}

/// Interrupted calls are repeated by the kernel and must still connect once.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn signals_do_not_break_connections() {
    let host = Host::new();
    host.prints(
        r#"
import signal
signal.signal(signal.SIGALRM, lambda *_: None)
signal.siginterrupt(signal.SIGALRM, False)
signal.setitimer(signal.ITIMER_REAL, 0.0002, 0.0002)
path = os.environ['HOME'] + '/run/allowed'
seen = {reach(path) for _ in range(3000)}
signal.setitimer(signal.ITIMER_REAL, 0) # The handler is gone once Python exits.
print(seen)"#,
        "{'allowed'}",
    );
}

/// A socket created after launch works, unlike a mount.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn selected_sockets_may_appear_after_launch() {
    let host = Host::new();
    let code = format!(
        "{PRELUDE}\nprint(refused(lambda: reach('x')), flush=True)\ntry: reach(os.environ['HOME'] + '/run/later')\nexcept FileNotFoundError: print('absent', flush=True)\nsys.stdin.readline(); print(reach(os.environ['HOME'] + '/run/later'))"
    );
    let mut child = host
        .command(&["/usr/bin/python3", "-c", &code])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = child.stdout.take().unwrap();
    let mut early = [0; 12];
    output.read_exact(&mut early).unwrap();
    assert_eq!(&early, b"True\nabsent\n");
    host.serve("run/later", "later");
    child.stdin.take().unwrap().write_all(b"\n").unwrap();
    let mut rest = String::new();
    output.read_to_string(&mut rest).unwrap();
    assert_eq!(rest.trim(), "later");
    assert!(child.wait().unwrap().success());
}

/// Nothing except the selected sockets is reachable, by any route.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn the_gate_opens_nothing_else() {
    let host = Host::new();
    // A host service with an abstract name, which has no path to deny.
    let name = format!("lilbox-gate-{}", std::process::id());
    let server = format!(
        "import socket\nfor kind in (1, 2):\n  s = socket.socket(1, kind); s.bind('\\0{name}' + str(kind)); kind == 1 and s.listen(); globals()['s%d' % kind] = s\nprint('up', flush=True)\ns2.settimeout(8)\ntry: s2.recv(9); print('RECEIVED')\nexcept TimeoutError: print('nothing')"
    );
    let mut service = Command::new("/usr/bin/python3")
        .args(["-c", &server])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut up = [0; 3];
    let mut heard = service.stdout.take().unwrap();
    heard.read_exact(&mut up).unwrap();

    host.prints(
        &format!(
            r#"
home = os.environ['HOME']
name = '\0{name}'
os.symlink(home + '/run/other', 'open/link')
os.symlink(home + '/run', 'open/dir')
for path in (home + '/run/other', home + '/w/visible', 'visible', name + '1',
             'open/link', 'open/dir/other', home + '/run/allowed/../other', home + '/run'):
    assert refused(lambda: reach(path)), path
# Datagram sockets could name any receiver, one message at a time.
for kind in (socket.SOCK_DGRAM, socket.SOCK_RAW, socket.SOCK_SEQPACKET):
    assert refused(lambda: socket.socket(U, kind)), kind
for kind in (socket.SOCK_DGRAM, socket.SOCK_RAW):
    assert refused(lambda: socket.socketpair(U, kind)), kind
# Connected pairs and unused stand-ins cannot be pointed elsewhere.
for kind in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET):
    pair, peer = socket.socketpair(U, kind)
    for path in (home + '/w/visible', name + '1', name + '2'):
        try: pair.connect(path); raise SystemExit('reached ' + path)
        except OSError: pass
    try: pair.sendto(b'x', name + '2')
    except OSError: pass
s = socket.socket(U)
assert refused(lambda: s.connect(home + '/run/other'))
assert reach(home + '/run/allowed') == 'allowed'
print('ok')"#
        ),
        "ok",
    );
    let mut rest = String::new();
    heard.read_to_string(&mut rest).unwrap();
    assert_eq!(rest.trim(), "nothing");
    service.wait().unwrap();
}

/// Changing the address or descriptor while the gate decides must not help.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn races_do_not_reach_other_sockets() {
    let host = Host::new();
    host.prints(
        r#"
import ctypes, time
libc = ctypes.CDLL(None, use_errno=True)
home = os.environ['HOME'].encode()
good, bad = [b'\x01\x00' + home + b'/run/' + n + b'\0' * 20 for n in (b'allowed', b'other\0\0')]
inet = b'\x02\x00' + bytes([0, 1, 127, 0, 0, 1]) + b'\0' * (len(good) - 8)
buffer = ctypes.create_string_buffer(good, len(good))
stop = False
def flip():
    while not stop:
        for value in (bad, inet, good): ctypes.memmove(buffer, value, len(value))
spare = os.open('/dev/null', os.O_RDONLY)
def swap(number):
    tcp = socket.socket()
    while not stop:
        keep = os.dup(number); os.dup2(tcp.fileno(), number); os.dup2(keep, number); os.close(keep)
threading.Thread(target=flip).start()
seen, end = set(), time.time() + 4
while time.time() < end:
    s = socket.socket(U)
    s.settimeout(None)
    if libc.connect(s.fileno(), buffer, len(good)) == 0:
        try:
            s.sendall(b'ping'); seen.add(s.recv(9).decode())
        except OSError: pass
    s.close()
stop = True
print(seen)"#,
        "{'allowed'}",
    );
}

/// Find the child process of lilbox: the fourth field of `stat` is the parent.
fn launcher(parent: u32) -> Option<u32> {
    fs::read_dir("/proc").unwrap().flatten().find_map(|entry| {
        let process: u32 = entry.file_name().to_str()?.parse().ok()?;
        let stat = fs::read_to_string(entry.path().join("stat")).ok()?;
        let after_name = stat.rsplit(')').next()?;
        let found: u32 = after_name.split_whitespace().nth(1)?.parse().ok()?;
        (found == parent).then_some(process)
    })
}

/// lilbox stays running for the gate, but must look like the program it launched.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn exit_status_and_signals_pass_through() {
    use std::os::unix::process::ExitStatusExt;
    let host = Host::new();
    let status = |script: &str| host.command(&["/bin/sh", "-c", script]).status().unwrap();
    assert_eq!(status("exit 7").code(), Some(7));
    assert_eq!(status("kill -TERM $$").code(), Some(128 + libc::SIGTERM));
    // Terminating lilbox ends the launcher, with and without a chance to react.
    for signal in [libc::SIGTERM, libc::SIGKILL] {
        let mut child = host
            .command(&["/bin/sh", "-c", "echo up; exec sleep 5"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut up = [0; 3];
        child.stdout.as_mut().unwrap().read_exact(&mut up).unwrap();
        let launcher = launcher(child.id()).expect("no launcher process");
        // SAFETY: signals only the process started above.
        unsafe { libc::kill(child.id() as i32, signal) };
        assert_eq!(child.wait().unwrap().signal(), Some(signal));
        std::thread::sleep(std::time::Duration::from_millis(200));
        // Gone, or dead and waiting for the system to collect it.
        let state = fs::read_to_string(format!("/proc/{launcher}/stat"));
        assert!(state.is_err() || state.is_ok_and(|s| s.contains(") Z ")));
    }
}

/// The override's own directory may be writable, so its links must be resolved.
#[test]
#[ignore = "requires the native host sandbox; run just test-sandbox"]
fn links_on_the_host_lead_only_to_selected_sockets() {
    let host = Host::new();
    symlink(host.home.join("run/allowed"), host.home.join("w/good")).unwrap();
    symlink(host.home.join("run/other"), host.home.join("w/open/bad")).unwrap();
    host.prints(
        "print(reach('good'), refused(lambda: reach('open/bad')))",
        "allowed True",
    );
}
