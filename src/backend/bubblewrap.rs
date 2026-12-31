//! Linux namespace and mount planning for bubblewrap, backed by a seccomp filter.
//! Missing denies are ignored at startup. Ordinary grants are mounted first, then
//! existing exclusions and the overrides inside them, parents before children.

use super::{Backend, SandboxCommand};
use crate::{
    config::{Mode, Network},
    policy::{Policy, canonicalize_future},
    rules::{Access, Effect, Rule},
};
use anyhow::{Context, Result, bail};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs::{self, File},
    io::{Seek, Write},
    os::fd::{AsRawFd, FromRawFd},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Command,
};

pub mod gate;
mod seccomp;

use seccomp::UnixSockets;

/// Stateless Linux backend; per-launch resources live in SandboxCommand.
pub struct Bubblewrap;
/// Fixed launcher location; do not resolve the enforcement tool through child PATH.
pub const EXECUTABLE: &str = "/usr/bin/bwrap";

/// Test subtree membership by path components, not by a string prefix.
fn covered(path: &Path, roots: &BTreeSet<PathBuf>) -> bool {
    roots.iter().any(|root| path.starts_with(root))
}

/// Sort parents before descendants, with lexical ordering to break depth ties.
fn ordered(paths: &BTreeSet<PathBuf>) -> Vec<&PathBuf> {
    let mut paths: Vec<_> = paths.iter().collect();
    paths.sort_by_key(|p| (p.components().count(), *p));
    paths
}

/// Whether a rule can expose its path. Redirected overrides cannot, and neither can
/// a socket override that a later profile closed.
fn exposes(policy: &Policy, rule: &Rule) -> bool {
    rule.effect != Effect::Deny
        && !rule.escapes(&policy.rules)
        && (rule.effect != Effect::Override(Access::Socket) || policy.socket_override_applies(rule))
}

/// Canonical grants and existing exclusions for this launch.
struct Mounts {
    /// Host subtrees exposed read-only unless also covered by a write grant.
    read: BTreeSet<PathBuf>,
    /// Host subtrees eligible for writable binds before exclusions are applied.
    write: BTreeSet<PathBuf>,
    /// Excluded paths. Only overrides can expose anything at or below them.
    deny: BTreeSet<PathBuf>,
}

impl Mounts {
    /// Select rule targets; absent denies were already dropped from the policy.
    fn new(policy: &Policy) -> Result<Self> {
        // Overrides also act as ordinary grants wherever no deny applies, which
        // happens when a child profile disables credential protection.
        let targets = |access: &[Access]| -> BTreeSet<PathBuf> {
            policy
                .rules
                .iter()
                .filter(|rule| match rule.effect {
                    Effect::Allow(given) | Effect::Override(given) => access.contains(&given),
                    Effect::Deny => false,
                })
                .filter(|rule| exposes(policy, rule))
                .map(|rule| rule.resolved.clone())
                .collect()
        };
        let mut deny = BTreeSet::new();
        for rule in policy.denies() {
            if rule.resolved == Path::new("/") {
                bail!("bubblewrap cannot deny the filesystem root");
            }
            if rule.resolved.try_exists()? {
                deny.insert(rule.resolved.clone());
            }
        }
        let mut write = targets(&[Access::Write]);
        if let Some(path) = &policy.temporary_tmpfs {
            write.remove(&canonicalize_future(path)?);
        }
        Ok(Self {
            // With service IPC, a socket is reachable only if its path is mounted.
            // Without it, the gate connects from outside, but many programs first
            // look for the file. A mounted path is readable, so these are read grants.
            read: targets(&[Access::Read, Access::Socket]),
            write,
            deny,
        })
    }

    /// A mount over a parent grant hides that host subtree. Only explicit grants
    /// below the private tmpfs can reintroduce host data, including ancestor pins.
    fn host_covered(&self, policy: &Policy, path: &Path, grants: &BTreeSet<PathBuf>) -> bool {
        grants.iter().any(|grant| {
            path.starts_with(grant)
                && !policy.tmpfs_roots().any(|root| {
                    path.starts_with(root) && (grant == root || !grant.starts_with(root))
                })
        })
    }

    /// Check baseline/grant write access; callers apply denies and ancestor pins.
    fn writable(&self, policy: &Policy, path: &Path) -> bool {
        (policy.mode == Mode::Open && !policy.tmpfs_roots().any(|root| path.starts_with(root)))
            || self.host_covered(policy, path, &self.write)
    }

    /// Check baseline/grant visibility before masking excluded subtrees.
    fn visible(&self, policy: &Policy, path: &Path) -> bool {
        self.writable(policy, path) || self.host_covered(policy, path, &self.read)
    }
}

/// Bind a host path at the same sandbox path with the requested write permission.
fn bind(args: &mut Vec<OsString>, path: &Path, write: bool) {
    args.push(if write { "--bind" } else { "--ro-bind" }.into());
    args.push(path.into());
    args.push(path.into());
}

/// Selected entries must stay bound to the validated object, including when
/// an override reopens one after a parent has been masked.
fn bind_entry(
    args: &mut Vec<OsString>,
    policy: &Policy,
    path: &Path,
    writable: bool,
    fd: &mut impl FnMut(Option<&Path>) -> Result<String>,
) -> Result<()> {
    if policy
        .view(path)
        .is_some_and(|v| v.entries.contains_key(path))
    {
        let option = if writable {
            "--bind-fd"
        } else {
            "--ro-bind-fd"
        };
        args.extend([option.into(), fd(Some(path))?.into(), path.into()]);
    } else {
        bind(args, path, writable);
    }
    Ok(())
}

/// Choose the syscall restriction for Unix sockets.
fn unix_sockets(policy: &Policy) -> UnixSockets {
    if policy.service_ipc {
        UnixSockets::Open
    } else if policy.opens_selected_sockets() {
        UnixSockets::Gated
    } else {
        UnixSockets::Blocked
    }
}

/// How one excluded or reopened path is presented inside the sandbox.
enum Cover {
    /// Host path mounted again because an override won.
    Reopened,
    /// Hidden behind an empty mount; true for a directory.
    Masked(bool),
    /// Hidden already, by a parent mask or because nothing exposes it.
    Hidden,
}

/// Mount exclusions and the overrides inside them, parents before children, so
/// that each mount replaces exactly the part of its parent that it covers.
fn cover_denied(
    args: &mut Vec<OsString>,
    policy: &Policy,
    mounts: &Mounts,
    fd: &mut impl FnMut(Option<&Path>) -> Result<String>,
) -> Result<()> {
    // Include every ancestor of a rule: mounting a reopened one again pins it, so
    // that it cannot be renamed to move a denied child out from under its mask.
    // Absent paths need no mount, and bubblewrap would create them on the host;
    // the nearest existing parent already decides the access there.
    let mut points = BTreeSet::new();
    for path in mounts.deny.iter().chain(&mounts.read).chain(&mounts.write) {
        points.extend(path.ancestors().map(Path::to_path_buf));
    }
    points.retain(|path| covered(path, &mounts.deny) && path.exists());

    // Decide which points an override exposes before emitting anything, because
    // a mask's permissions depend on whether something is mounted inside it.
    let mut reopened = BTreeSet::new();
    for path in &points {
        let region = policy.region(path);
        if region.read || region.write || region.socket {
            reopened.insert(path.clone());
        }
    }
    let mut done: Vec<(PathBuf, Cover)> = Vec::new();
    for path in ordered(&points) {
        // Something is mounted below this path, so it must exist in the sandbox.
        let passable = reopened.iter().any(|child| child.starts_with(path));
        if reopened.contains(path) {
            bind_entry(args, policy, path, policy.region(path).write, fd)?;
            done.push((path.clone(), Cover::Reopened));
            continue;
        }
        // Points are parent-first, so the last covering entry is the nearest.
        let exposed = match done.iter().rev().find(|(p, _)| path.starts_with(p)) {
            Some((_, Cover::Reopened)) => true,
            Some(_) => false,
            None => {
                // A closed profile may not mount this path at all. Mask it anyway
                // when passable; bubblewrap would otherwise create a listable one.
                passable
                    || mounts.visible(policy, path)
                    || policy.tmpfs_roots().any(|root| path.starts_with(root))
            }
        };
        if !exposed {
            done.push((path.clone(), Cover::Hidden));
        } else if path.is_dir() {
            // Search permission alone lets programs reach a reopened child by
            // name without listing what else the directory contained.
            args.extend([
                "--perms".into(),
                if passable { "111" } else { "000" }.into(),
                "--tmpfs".into(),
                path.into(),
            ]);
            done.push((path.clone(), Cover::Masked(true)));
        } else {
            args.extend([
                "--perms".into(),
                "000".into(),
                "--ro-bind-data".into(),
                fd(None)?.into(),
                path.into(),
            ]);
            done.push((path.clone(), Cover::Masked(false)));
        }
    }
    // Mount points inside a mask had to be created first; now freeze the masks.
    // Remounting affects only the mask, not the writable binds inside it.
    for (path, cover) in &done {
        if matches!(cover, Cover::Masked(true)) {
            args.extend(["--remount-ro".into(), path.into()]);
        }
    }
    Ok(())
}

/// Build the ordered launcher arguments shared by inspection and execution.
/// Descriptor suppliers allow rendering placeholders without allocating memfds.
fn arguments(
    policy: &Policy,
    mut fd: impl FnMut(Option<&Path>) -> Result<String>,
    seccomp_fd: &str,
) -> Result<Vec<OsString>> {
    let unix = unix_sockets(policy);
    seccomp::filter(policy.network, unix)?; // Also reject unsupported syscall ABIs.
    if policy.mode == Mode::Closed && !policy.basic_runtime {
        bail!(
            "bubblewrap requires runtime.basic=true in closed mode; refusing to grant implicit execution"
        );
    }
    if !policy.keychain {
        bail!(
            "runtime.keychain=false is macOS-only; Linux service IPC is controlled by runtime.service_ipc"
        );
    }
    // Linux desktops offer the clipboard through the display socket only, which
    // X11 programs can also use to watch and control other windows.
    if policy.clipboard && !policy.service_ipc {
        bail!(
            "runtime.clipboard = true needs runtime.service_ipc = true on Linux, where the clipboard cannot be separated from other desktop access; many terminals can copy without it (OSC 52)"
        );
    }
    if policy.clipboard_explicit && !policy.clipboard && policy.service_ipc {
        bail!(
            "runtime.clipboard = false cannot be enforced on Linux while runtime.service_ipc = true; set runtime.service_ipc = false, or remove runtime.clipboard"
        );
    }
    if unix == UnixSockets::Gated {
        gate::check_kernel()?;
    }
    let mounts = Mounts::new(policy)?;
    // These trees must never expose host processes, devices, or kernel controls.
    for grant in mounts.read.iter().chain(&mounts.write).chain(&mounts.deny) {
        if ["/proc", "/dev", "/sys"]
            .iter()
            .any(|root| grant.starts_with(root))
        {
            bail!(
                "bubblewrap reserves /proc, /dev and /sys for its private runtime; unsupported policy path {}",
                grant.display()
            );
        }
    }
    let mut args: Vec<OsString> = [
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        // The host's terminal process group is outside the PID namespace.
        // Detach its controlling session while retaining the stdio descriptors;
        // otherwise interactive dash can fail restoring an invisible group.
        "--new-session",
        "--cap-drop",
        "ALL",
    ]
    .into_iter()
    .map(Into::into)
    .collect();
    if policy.network == Network::Deny {
        args.push("--unshare-net".into());
    }
    if policy.mode == Mode::Open {
        bind(&mut args, Path::new("/"), true);
    } else {
        // Retain symlinks such as /lib -> usr/lib. Binding both spellings as
        // independent trees could expose a denied descendant via the other one.
        let mut links = BTreeSet::new();
        let mut pending: Vec<_> = policy
            .rules
            .iter()
            .filter(|rule| exposes(policy, rule))
            .chain(policy.private_directories.iter().map(|v| &v.root))
            .flat_map(|rule| rule.paths().map(Clone::clone))
            .collect();
        while let Some(path) = pending.pop() {
            for prefix in path.ancestors() {
                if !prefix.is_symlink() {
                    continue;
                }
                let parent = prefix.parent().context("symlink without parent")?;
                // Emit the link in its real directory. A lexical parent can
                // itself be a link to a tree that has yet to be mounted.
                let directory = fs::canonicalize(parent)?;
                let link = directory.join(prefix.file_name().context("symlink without name")?);
                if links.insert(link) {
                    pending.push(directory.join(fs::read_link(prefix)?));
                }
            }
        }
        for link in ordered(&links) {
            if covered(link, &mounts.deny) {
                continue;
            }
            args.push("--symlink".into());
            args.push(fs::read_link(link)?.into());
            args.push(link.into());
        }
    }
    // Pins prevent ancestor renames, which would expose a denied child or let a
    // program prepare a different tree, with links, for the next launch to grant.
    // Only bind already-granted host trees;
    // binding a synthetic ancestor in closed mode would leak ungranted files.
    let mut bindings: BTreeSet<_> = mounts.read.union(&mounts.write).cloned().collect();
    bindings.extend(policy.tmpfs_roots().map(Path::to_path_buf));
    for rule in mounts
        .deny
        .iter()
        .chain(&mounts.read)
        .chain(&mounts.write)
        .chain(policy.private_directories.iter().map(|v| &v.root.resolved))
    {
        bindings.extend(
            rule.ancestors()
                .skip(1)
                .filter(|p| p.parent().is_some() && p.is_dir() && mounts.visible(policy, p))
                .map(Path::to_path_buf),
        );
    }
    // Parent-first bindings prevent a later parent mount from undoing a child grant.
    for path in ordered(&bindings) {
        if covered(path, &mounts.deny) {
            continue;
        }
        if policy.tmpfs_roots().any(|root| root == path) {
            args.extend([
                "--perms".into(),
                "700".into(),
                "--tmpfs".into(),
                path.into(),
            ]);
            continue;
        }
        let writable = mounts.writable(policy, path);
        if policy
            .view(path)
            .is_some_and(|v| v.entries.contains_key(path))
            || path.try_exists()?
        {
            bind_entry(&mut args, policy, path, writable, &mut fd)?;
        } else if writable {
            args.extend(["--bind-try".into(), path.into(), path.into()]);
        }
    }
    args.extend(
        [
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/sys",
            "--remount-ro",
            "/sys",
        ]
        .map(Into::into),
    );
    cover_denied(&mut args, policy, &mounts, &mut fd)?;
    if policy.mode == Mode::Closed {
        args.extend(["--remount-ro".into(), "/".into()]);
    }
    args.extend(["--seccomp".into(), seccomp_fd.into(), "--".into()]);
    // Rebound siblings and symlink text also enter the rendered policy, even
    // when they were discovered from the filesystem rather than profile fields.
    for arg in &args {
        let text = arg
            .to_str()
            .context("bubblewrap policy paths must be UTF-8")?;
        if text.chars().any(char::is_control) {
            bail!("control character in bubblewrap policy path");
        }
    }
    Ok(args)
}

/// Pin the selected host object through mount setup. Refuse a renamed source,
/// symlink or special file rather than following a changed path.
fn open_private_entry(path: &Path) -> Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("cannot open private directory entry {}", path.display()))?;
    let meta = file.metadata()?;
    if !(meta.is_file() || meta.is_dir())
        || fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))? != path
    {
        bail!("private directory entry changed: {}", path.display());
    }
    Ok(file)
}

/// Store policy bytes in an anonymous file positioned for bubblewrap to read.
/// It remains close-on-exec until the launch layer explicitly preserves it.
fn memory_file(name: &std::ffi::CStr, data: &[u8]) -> Result<File> {
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd == -1 {
        return Err(std::io::Error::last_os_error())
            .context("cannot create bubblewrap policy descriptor");
    }
    // SAFETY: memfd_create returned a fresh valid descriptor; File becomes its
    // sole owner and closes it on any later setup error.
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(data)?;
    file.rewind()?;
    Ok(file)
}

impl Backend for Bubblewrap {
    /// Render shell-quoted diagnostic text; execution uses the original argv vector.
    fn render(&self, policy: &Policy) -> Result<String> {
        let args = arguments(
            policy,
            |path| {
                Ok(path.map_or_else(
                    || "<empty-file-fd>".into(),
                    |p| format!("<bind-fd:{}>", p.display()),
                ))
            },
            "<seccomp-fd>",
        )?;
        let mut output = format!(
            "# bubblewrap arguments; fd placeholders are supplied by lilbox\n# seccomp: {}; runtime.service_ipc={}\n{}{}",
            seccomp::description(policy.network),
            policy.service_ipc,
            if unix_sockets(policy) == UnixSockets::Gated {
                "# lilbox stays running and connects only sockets named in filesystem.override.allow_sockets\n"
            } else {
                ""
            },
            EXECUTABLE
        );
        for arg in args {
            output.push_str(if arg.to_string_lossy().starts_with("--") {
                "\n  "
            } else {
                " "
            });
            output.push('\'');
            output.push_str(&arg.to_string_lossy().replace('\'', "'\\''"));
            output.push('\'');
        }
        output.push('\n');
        Ok(output)
    }

    /// Allocate filter/mask descriptors and retain their owners through exec.
    fn command(&self, policy: &Policy) -> Result<SandboxCommand> {
        if !Path::new(EXECUTABLE).is_file() {
            bail!("/usr/bin/bwrap is unavailable; install bubblewrap; refusing to run unsandboxed");
        }
        let filter = memory_file(
            c"lilbox-seccomp",
            &seccomp::filter(policy.network, unix_sockets(policy))?,
        )?;
        let filter_fd = filter.as_raw_fd().to_string();
        let mut files = vec![filter];
        let args = arguments(
            policy,
            |path| {
                let file = match path {
                    Some(path) => open_private_entry(path)?,
                    None => memory_file(c"lilbox-empty", &[])?,
                };
                let fd = file.as_raw_fd().to_string();
                files.push(file);
                Ok(fd)
            },
            &filter_fd,
        )?;
        let mut command = Command::new(EXECUTABLE);
        command.args(args);
        // The filter above lets Unix sockets through to the gate, so both must go
        // together. The launch layer refuses to start the command without it.
        let gate = match unix_sockets(policy) {
            UnixSockets::Gated => Some(gate::Gate::new()?),
            _ => None,
        };
        Ok(SandboxCommand {
            command,
            files,
            gate,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config, policy::ContextPaths};

    /// Deny ancestor pins must not restore host data hidden by a private tmpfs,
    /// even when a broader workspace/root grant covers its mount location.
    #[test]
    fn private_tmpfs_hides_parent_grants_but_allows_explicit_children() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(fixture.path()).unwrap();
        let scratch = root.join("scratch");
        let hidden = scratch.join("hidden");
        let exposed = scratch.join("exposed");
        fs::create_dir_all(&hidden).unwrap();
        fs::create_dir(&exposed).unwrap();
        fs::write(hidden.join("secret"), "fixture").unwrap();
        let paths = ContextPaths {
            home: root.join("home"),
            cwd: root.clone(),
            config: root.join("config"),
            temporary: scratch.clone(),
        };
        for mode in ["closed", "open"] {
            let profile = config::parse(&format!(
                "version=1\nmode='{mode}'\n[filesystem]\nprotect_credentials=false\nallow_write=['${{CWD}}']\nallow_read=['scratch/exposed']\ndeny=['scratch/hidden/secret']\n[runtime]\nbasic=true\ntemporary_directory=true\ntemp_dir='private'"
            )).unwrap();
            let policy = Policy::resolve(&profile, &paths).unwrap();
            let args = arguments(&policy, |_| Ok("10".into()), "11").unwrap();
            let host_binds: BTreeSet<_> = args
                .windows(3)
                .filter(|args| args[0] == "--bind" || args[0] == "--ro-bind")
                .map(|args| PathBuf::from(&args[1]))
                .collect();
            assert!(!host_binds.contains(&scratch));
            assert!(!host_binds.contains(&hidden));
            assert!(host_binds.contains(&exposed));
            assert!(
                args.windows(2)
                    .any(|args| args[0] == "--tmpfs" && args[1] == scratch)
            );
        }
    }
}
