//! Opens selected Unix sockets for a Linux sandbox that blocks all others.
//!
//! The filter passed to bubblewrap cannot see the path given to connect(2). A second
//! filter therefore pauses `socket` and `connect`, and lilbox answers from outside:
//!
//! 1. `socket(AF_UNIX)` returns a stand-in: one end of a dead socket pair. The kernel
//!    considers it connected already, so it can never reach another socket.
//! 2. `connect` on a stand-in asks for a path. If the policy allows it, lilbox connects
//!    a new socket itself and puts it in the stand-in's place.
//! 3. Every other `connect` continues in the kernel. That is safe even if the program
//!    changes its arguments meanwhile, because no process in the sandbox ever holds a
//!    Unix socket that could still be connected.
//!
//! If lilbox stops, the kernel fails both calls, so nothing is opened by accident.

use super::seccomp;
use crate::policy::{Policy, canonicalize_future};
use anyhow::{Context, Result, bail};
use std::{
    collections::VecDeque,
    fs::{self, File},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            ffi::OsStringExt,
            fs::{FileExt, FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    path::{Component, Path, PathBuf},
    process::{Command, ExitStatus},
};

/// Newest stand-ins to remember. An older one reports "already connected".
const STAND_INS: usize = 4096;
/// Size of `sockaddr_un`: a two-byte family and up to 108 path bytes.
const ADDRESS: usize = 110;
/// Signals passed on to bubblewrap, which used to receive them directly.
const FORWARDED: [i32; 6] = [
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGTERM,
    libc::SIGUSR1,
    libc::SIGUSR2,
];

/// The filter, and the channel that carries its kernel listener back to lilbox.
pub struct Gate {
    /// Program that pauses `socket(AF_UNIX)` and `connect`.
    filter: Vec<libc::sock_filter>,
    /// lilbox's end of the channel.
    ours: UnixStream,
    /// The launcher's end; close-on-exec, so the sandbox never sees it.
    theirs: UnixStream,
}

/// What the launcher process needs between fork and exec.
pub struct Installer {
    /// See `Gate::filter`.
    filter: Vec<libc::sock_filter>,
    /// Descriptor number of `Gate::theirs`.
    channel: RawFd,
}

/// Refuse kernels without SECCOMP_IOCTL_NOTIF_ADDFD, which arrived in Linux 5.9.
pub fn check_kernel() -> Result<()> {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .context("cannot read the Linux version")?;
    if !supported(&release) {
        bail!(
            "filesystem.override.allow_sockets with runtime.service_ipc = false needs Linux 5.9 or newer; this is {}",
            release.trim()
        );
    }
    Ok(())
}

/// Compare the leading `major.minor` of a kernel release.
fn supported(release: &str) -> bool {
    let mut parts = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|part| part.parse::<u32>().unwrap_or(0));
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0)) >= (5, 9)
}

impl Gate {
    /// Prepare the filter and channel without changing this process.
    pub fn new() -> Result<Self> {
        let (ours, theirs) = UnixStream::pair().context("cannot create socket gate channel")?;
        Ok(Self {
            filter: seccomp::gate_filter()?,
            ours,
            theirs,
        })
    }

    /// Copy what the launcher needs, so that its callback allocates nothing.
    pub fn installer(&self) -> Installer {
        Installer {
            filter: self.filter.clone(),
            channel: self.theirs.as_raw_fd(),
        }
    }

    /// Start the launcher, answer its requests, and exit as it does. Only a failed
    /// start returns.
    pub fn supervise(self, command: &mut Command, policy: &Policy) -> Result<()> {
        let mut child = command.spawn()?;
        drop(self.theirs);
        let started = receive(&self.ours)
            .context("the sandbox launcher did not provide its socket listener")
            .and_then(|listener| Ok((listener, signals()?)));
        let (listener, signals) = match started {
            Ok(started) => started,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        };
        let mut broker = Broker {
            listener,
            policy,
            stand_ins: VecDeque::new(),
        };
        let mut sources =
            [broker.listener.as_raw_fd(), signals.as_raw_fd()].map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
        loop {
            // Check first: the launcher may have exited before signals were blocked.
            if let Some(status) = child.try_wait()? {
                exit_like(status);
            }
            // SAFETY: `sources` is a valid array of the given length.
            if unsafe { libc::poll(sources.as_mut_ptr(), 2, -1) } == -1 {
                continue;
            }
            if sources[0].revents & libc::POLLIN != 0 {
                broker.answer();
            } else if sources[0].revents != 0 {
                // No filtered process is left. A negative descriptor is ignored.
                sources[0].fd = -1;
            }
            if sources[1].revents != 0 {
                forward(&signals, child.id());
            }
        }
    }
}

impl Installer {
    /// Descriptor that must stay open until `install` has run.
    pub fn channel(&self) -> RawFd {
        self.channel
    }

    /// Install the filter in the launcher and send its listener to lilbox. Runs
    /// between fork and exec: no allocation, locks, or buffered I/O.
    pub fn install(&self) -> io::Result<()> {
        let program = libc::sock_fprog {
            len: self.filter.len() as u16,
            filter: self.filter.as_ptr().cast_mut(),
        };
        // SAFETY: plain system calls; `program` points to a live filter.
        let listener = unsafe {
            // The launcher must not outlive lilbox, whose exit ends the session.
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == -1
                // Required for unprivileged filters; bubblewrap sets it as well.
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1
            {
                return Err(io::Error::last_os_error());
            }
            let load = |flags: libc::c_ulong| {
                let mode = libc::SECCOMP_SET_MODE_FILTER;
                libc::syscall(libc::SYS_seccomp, mode, flags, &program)
            };
            let listen = libc::SECCOMP_FILTER_FLAG_NEW_LISTENER;
            // The second flag holds other signals once lilbox works on a request, so
            // that the call is not interrupted and repeated. Linux before 5.19 does
            // not know it; `Issued::connected` handles repeated calls there.
            match load(listen | libc::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV) {
                -1 if errno() == libc::EINVAL => load(listen),
                listener => listener,
            }
        };
        if listener == -1 {
            return Err(io::Error::last_os_error());
        }
        send(self.channel, listener as RawFd)
        // The listener is close-on-exec, so the sandbox cannot answer itself.
    }
}

/// Aligned space for one control message that carries one descriptor.
#[repr(C)]
union Control {
    /// Forces the alignment that the kernel expects.
    header: libc::cmsghdr,
    /// Larger than CMSG_SPACE of one descriptor on 64-bit Linux.
    bytes: [u8; 32],
}

/// Run `action` with a message of one byte plus room for one descriptor.
fn with_message<T>(action: impl FnOnce(&mut libc::msghdr) -> T) -> T {
    let mut byte = 0u8;
    let mut data = libc::iovec {
        iov_base: (&raw mut byte).cast(),
        iov_len: 1,
    };
    let mut control = Control { bytes: [0; 32] };
    // SAFETY: msghdr is plain data, for which all-zero bytes are valid.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut data;
    message.msg_iovlen = 1;
    message.msg_control = (&raw mut control).cast();
    // SAFETY: CMSG_SPACE only computes a size.
    message.msg_controllen = unsafe { libc::CMSG_SPACE(4) } as _;
    action(&mut message)
}

/// Pass one descriptor over a Unix socket.
fn send(channel: RawFd, descriptor: RawFd) -> io::Result<()> {
    // SAFETY: with_message provides a header and space for one descriptor.
    with_message(|message| unsafe {
        let header = libc::CMSG_FIRSTHDR(message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(4) as _;
        libc::CMSG_DATA(header)
            .cast::<RawFd>()
            .write_unaligned(descriptor);
        if libc::sendmsg(channel, message, libc::MSG_NOSIGNAL) == 1 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    })
}

/// Take the descriptor that `send` passed.
fn receive(channel: &UnixStream) -> Result<OwnedFd> {
    // SAFETY: the kernel fills the header, which is checked before use. A received
    // descriptor is new and has no other owner.
    with_message(|message| unsafe {
        if libc::recvmsg(channel.as_raw_fd(), message, libc::MSG_CMSG_CLOEXEC) != 1 {
            bail!("no message: {}", io::Error::last_os_error());
        }
        let header = libc::CMSG_FIRSTHDR(message);
        if header.is_null() || (*header).cmsg_type != libc::SCM_RIGHTS {
            bail!("message without a descriptor");
        }
        let descriptor = libc::CMSG_DATA(header).cast::<RawFd>().read_unaligned();
        Ok(OwnedFd::from_raw_fd(descriptor))
    })
}

/// Receive signals as data. SIGCHLD wakes the loop when the launcher exits.
fn signals() -> Result<OwnedFd> {
    // SAFETY: the set is initialized before use; signalfd returns a new descriptor.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for signal in FORWARDED.iter().chain(&[libc::SIGCHLD]) {
            libc::sigaddset(&mut set, *signal);
        }
        if libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) == -1 {
            return Err(io::Error::last_os_error()).context("cannot block signals");
        }
        let fd = libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
        if fd == -1 {
            return Err(io::Error::last_os_error()).context("cannot receive signals");
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// Pass one pending signal to the launcher.
fn forward(signals: &OwnedFd, launcher: u32) {
    // SAFETY: signalfd_siginfo is plain data, and read stays within its size.
    unsafe {
        let mut info: libc::signalfd_siginfo = std::mem::zeroed();
        let size = size_of_val(&info);
        let read = libc::read(signals.as_raw_fd(), (&raw mut info).cast(), size);
        // The terminal signals the whole foreground group, launcher included.
        if read == size as isize
            && info.ssi_signo != libc::SIGCHLD as u32
            && info.ssi_code != libc::SI_KERNEL
        {
            libc::kill(launcher as i32, info.ssi_signo as i32);
        }
    }
}

/// Exit with the launcher's status, or die by the same signal.
fn exit_like(status: ExitStatus) -> ! {
    use std::os::unix::process::ExitStatusExt;
    if let Some(signal) = status.signal() {
        // SAFETY: restores default handling of one signal and raises it. The core
        // limit keeps this process's environment out of core files.
        unsafe {
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            libc::setrlimit(libc::RLIMIT_CORE, &limit);
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, signal);
            libc::signal(signal, libc::SIG_DFL);
            libc::raise(signal);
            libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        }
        std::process::exit(128 + signal);
    }
    std::process::exit(status.code().unwrap_or(1));
}

/// Answer to one paused system call.
enum Reply {
    /// Return this value.
    Value(i64),
    /// Fail with this error number.
    Fail(i32),
    /// Let the kernel run the call. Never used for `socket(AF_UNIX)`.
    Continue,
}

/// A socket that lilbox gave to the sandbox and may see again in `connect`.
struct Issued {
    /// Socket inode, visible as `/proc/PID/fd/N -> socket:[INODE]`.
    inode: u64,
    /// Already connected by lilbox. A signal can interrupt the call before its answer
    /// arrives. The kernel then repeats the call, and the repetition must succeed. A
    /// program that connects twice sees success too, instead of "already connected".
    connected: bool,
}

/// Answers paused calls for one sandbox.
struct Broker<'a> {
    /// Kernel listener of the installed filter.
    listener: OwnedFd,
    /// Decides which paths may be connected; the same rules as everywhere else.
    policy: &'a Policy,
    /// Issued sockets, newest last.
    stand_ins: VecDeque<Issued>,
}

impl Broker<'_> {
    /// Receive one request and answer it. Any problem denies the request.
    fn answer(&mut self) {
        // SAFETY: plain kernel structures, for which all-zero bytes are valid. The
        // request must be zeroed before the kernel fills it.
        let mut request: libc::seccomp_notif = unsafe { std::mem::zeroed() };
        if self.control(libc::SECCOMP_IOCTL_NOTIF_RECV, &mut request) == -1 {
            return; // The calling process is gone.
        }
        let reply = match i64::from(request.data.nr) {
            libc::SYS_socket => self.socket(&request),
            libc::SYS_connect => self.connect(&request),
            _ => Err(libc::EPERM),
        }
        .unwrap_or_else(Reply::Fail);
        let mut response: libc::seccomp_notif_resp = unsafe { std::mem::zeroed() };
        response.id = request.id;
        match reply {
            Reply::Value(value) => response.val = value,
            Reply::Fail(errno) => response.error = -errno,
            Reply::Continue => response.flags = libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32,
        }
        // Failure means that the call was interrupted, which needs no answer.
        self.control(libc::SECCOMP_IOCTL_NOTIF_SEND, &mut response);
    }

    /// Issue a request on the listener.
    fn control<T>(&self, request: libc::Ioctl, argument: &mut T) -> i32 {
        // SAFETY: callers pair each request with its structure from libc.
        unsafe { libc::ioctl(self.listener.as_raw_fd(), request, argument) }
    }

    /// Record an issued socket and forget the oldest beyond the limit.
    fn remember(&mut self, inode: u64, connected: bool) {
        if self.stand_ins.len() == STAND_INS {
            self.stand_ins.pop_front();
        }
        self.stand_ins.push_back(Issued { inode, connected });
    }

    /// Whether the paused thread still waits. Its number could otherwise belong to
    /// another process by now, and /proc would describe that one.
    fn waiting(&self, request: &libc::seccomp_notif) -> Result<(), i32> {
        let mut id = request.id;
        match self.control(libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &mut id) {
            0 => Ok(()),
            _ => Err(libc::EPERM),
        }
    }

    /// Give the calling process a copy of `socket`, as a new descriptor or in place
    /// of an existing one. Returns its number.
    fn give(
        &self,
        request: &libc::seccomp_notif,
        socket: &OwnedFd,
        replace: Option<u32>,
        close_on_exec: bool,
    ) -> Result<i32, i32> {
        // SAFETY: plain kernel structure, for which all-zero bytes are valid.
        let mut add: libc::seccomp_notif_addfd = unsafe { std::mem::zeroed() };
        add.id = request.id;
        add.srcfd = socket.as_raw_fd() as u32;
        if let Some(number) = replace {
            add.flags = libc::SECCOMP_ADDFD_FLAG_SETFD as u32;
            add.newfd = number;
        }
        if close_on_exec {
            add.newfd_flags = libc::O_CLOEXEC as u32;
        }
        match self.control(libc::SECCOMP_IOCTL_NOTIF_ADDFD, &mut add) {
            -1 => Err(errno()),
            number => Ok(number),
        }
    }

    /// Answer `socket(AF_UNIX, type, protocol)` with a stand-in. Datagram sockets can
    /// name a new receiver in every message, so they stay blocked.
    fn socket(&mut self, request: &libc::seccomp_notif) -> Result<Reply, i32> {
        let kind = request.data.args[1] as i32;
        let flags = libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        if kind & !flags != libc::SOCK_STREAM {
            return Err(libc::EPERM);
        }
        if ![0, libc::PF_UNIX].contains(&(request.data.args[2] as i32)) {
            return Err(libc::EPROTONOSUPPORT);
        }
        // The other end closes here, so nobody can ever use this pair to talk.
        let (stand_in, _) = UnixStream::pair().map_err(code)?;
        stand_in
            .set_nonblocking(kind & libc::SOCK_NONBLOCK != 0)
            .map_err(code)?;
        let stand_in = OwnedFd::from(stand_in);
        let inode = inode(&stand_in)?;
        let number = self.give(request, &stand_in, None, kind & libc::SOCK_CLOEXEC != 0)?;
        self.remember(inode, false);
        Ok(Reply::Value(number.into()))
    }

    /// Answer `connect(descriptor, address, length)`. Options that the program set on
    /// the stand-in are not carried over.
    fn connect(&mut self, request: &libc::seccomp_notif) -> Result<Reply, i32> {
        let [descriptor, address, length, ..] = request.data.args;
        let descriptor = descriptor as u32;
        let process = PathBuf::from(format!("/proc/{}", request.pid));
        let link = fs::read_link(process.join(format!("fd/{descriptor}")));
        // Anything that is not a stand-in is harmless; see the notes on this file.
        let Some(index) = link.ok().and_then(|link| {
            let text = link.to_str()?;
            let inode = text.strip_prefix("socket:[")?.strip_suffix(']')?;
            let inode: u64 = inode.parse().ok()?;
            self.stand_ins.iter().rposition(|s| s.inode == inode)
        }) else {
            return Ok(Reply::Continue);
        };
        if self.stand_ins[index].connected {
            return Ok(Reply::Value(0));
        }
        let path = requested(&process, address, length as usize)?;
        let info = fs::read_to_string(process.join(format!("fdinfo/{descriptor}")));
        let flags = info.map_err(code)?;
        let flags = flags
            .lines()
            .find_map(|line| line.strip_prefix("flags:"))
            .and_then(|flags| i32::from_str_radix(flags.trim(), 8).ok())
            .ok_or(libc::EPERM)?;
        // Everything read from /proc above described the right process.
        self.waiting(request)?;

        let socket = open(self.policy, &path)?;
        socket
            .set_nonblocking(flags & libc::O_NONBLOCK != 0)
            .map_err(code)?;
        let socket = OwnedFd::from(socket);
        let inode = inode(&socket)?;
        self.give(
            request,
            &socket,
            Some(descriptor),
            flags & libc::O_CLOEXEC != 0,
        )?;
        self.stand_ins.remove(index);
        self.remember(inode, true);
        Ok(Reply::Value(0))
    }
}

/// Error number of the last failed system call.
fn errno() -> i32 {
    code(io::Error::last_os_error())
}

/// Error number to report for a failed operation.
fn code(error: io::Error) -> i32 {
    error.raw_os_error().unwrap_or(libc::EPERM)
}

/// Inode that identifies a socket in /proc.
fn inode(socket: &OwnedFd) -> Result<u64, i32> {
    let file = File::from(socket.try_clone().map_err(code)?);
    Ok(file.metadata().map_err(code)?.ino())
}

/// Copy the path out of the caller's `sockaddr_un`, and make it absolute.
fn requested(process: &Path, address: u64, length: usize) -> Result<PathBuf, i32> {
    if !(3..=ADDRESS).contains(&length) {
        return Err(libc::EINVAL);
    }
    let mut bytes = vec![0; length];
    File::open(process.join("mem"))
        .and_then(|memory| memory.read_exact_at(&mut bytes, address))
        .map_err(|_| libc::EPERM)?;
    let path = bytes.split_off(2);
    if i32::from(u16::from_ne_bytes([bytes[0], bytes[1]])) != libc::AF_UNIX {
        return Err(libc::EINVAL);
    }
    let end = path.iter().position(|b| *b == 0).unwrap_or(path.len());
    if end == 0 {
        return Err(libc::EPERM); // An abstract name; no rule can allow one.
    }
    let path = PathBuf::from(std::ffi::OsString::from_vec(path[..end].to_vec()));
    if path.is_absolute() {
        return Ok(path);
    }
    let directory = fs::read_link(process.join("cwd")).map_err(code)?;
    Ok(directory.join(path))
}

/// Connect to a socket on the host if the policy allows exactly that socket.
fn open(policy: &Policy, path: &Path) -> Result<UnixStream, i32> {
    // Decide on the real location: a program may write inside an allowed directory
    // and could place a link to another socket there.
    let real = canonicalize_future(path).map_err(|_| libc::EPERM)?;
    let plain = real
        .components()
        .all(|part| matches!(part, Component::RootDir | Component::Normal(_)));
    if !plain || !policy.region(&real).socket {
        return Err(libc::EPERM);
    }
    // Open it without following links, in case one appeared since the decision, and
    // connect to the opened file rather than to its name.
    let name = std::ffi::CString::new(real.into_os_string().into_vec()).map_err(|_| libc::EPERM)?;
    // SAFETY: open_how is plain data, for which all-zero bytes are valid; openat2
    // returns a new descriptor.
    let file = unsafe {
        let mut how: libc::open_how = std::mem::zeroed();
        how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
        how.resolve = libc::RESOLVE_NO_SYMLINKS;
        let size = size_of_val(&how);
        let fd = libc::syscall(libc::SYS_openat2, libc::AT_FDCWD, name.as_ptr(), &how, size);
        if fd == -1 {
            return Err(errno());
        }
        File::from_raw_fd(fd as RawFd)
    };
    if !file.metadata().map_err(code)?.file_type().is_socket() {
        return Err(libc::ECONNREFUSED);
    }
    dial(&format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// Connect without waiting, so that a busy server cannot stall other requests.
fn dial(path: &str) -> Result<UnixStream, i32> {
    // SAFETY: the address is zeroed plain data and the short path fits with its NUL.
    unsafe {
        let flags = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        let fd = libc::socket(libc::AF_UNIX, flags, 0);
        if fd == -1 {
            return Err(errno());
        }
        let socket = UnixStream::from_raw_fd(fd);
        let mut address: libc::sockaddr_un = std::mem::zeroed();
        address.sun_family = libc::AF_UNIX as _;
        for (to, from) in address.sun_path.iter_mut().zip(path.bytes()) {
            *to = from as _;
        }
        let size = size_of_val(&address) as libc::socklen_t;
        if libc::connect(fd, (&raw const address).cast(), size) == -1 {
            return Err(errno());
        }
        Ok(socket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Distribution suffixes must not confuse the version check.
    #[test]
    fn kernel_versions_are_compared_numerically() {
        for release in ["5.9.0", "5.15.0-91-generic", "6.8.0", "10.0-rc1"] {
            assert!(supported(release), "{release}");
        }
        for release in ["5.8.18", "4.19.0-25-amd64", "3.10", ""] {
            assert!(!supported(release), "{release}");
        }
    }
}
