//! Scratch-directory validation and the final Unix process replacement.
//! Close ambient descriptors and harden the process before entering the backend.

use crate::{
    backend::{Backend, SandboxCommand},
    environment::ChildEnvironment,
    policy::Policy,
};
use anyhow::{Context, Result, bail};
use std::{ffi::OsString, fs, path::Path};

/// Create private scratch storage, or validate an existing directory without chmod.
#[cfg(unix)]
pub fn prepare_temporary(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    crate::trust::directory(path, false)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .context("cannot create private temporary directory")?;
    validate_temporary(path)
}

/// Inspect existing scratch storage without creating or changing it.
#[cfg(unix)]
pub fn validate_temporary(path: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    crate::trust::directory(path, false)?;
    let metadata = fs::symlink_metadata(path)?;
    // Do not chmod an existing directory: it may be someone else's or a symlink.
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        bail!(
            "temporary directory must be an owned, non-symlink directory with mode 0700: {}",
            path.display()
        );
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    /// Reuse secure scratch storage, but reject unsafe paths without repairing their modes.
    #[test]
    fn temporary_directory_rejects_symlinks_and_insecure_permissions() {
        let root = tempfile::tempdir().unwrap();
        let scratch = root.path().join("nested/tmp");
        prepare_temporary(&scratch).unwrap();
        prepare_temporary(&scratch).unwrap();
        assert_eq!(
            fs::metadata(&scratch).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let link = root.path().join("link");
        symlink(&scratch, &link).unwrap();
        assert!(prepare_temporary(&link).is_err());
        fs::set_permissions(&scratch, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(prepare_temporary(&scratch).is_err());
        assert_eq!(
            fs::metadata(&scratch).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }
}

/// Reject scratch validation where Unix ownership and mode checks are unavailable.
#[cfg(not(unix))]
pub fn validate_temporary(_path: &Path) -> Result<()> {
    bail!("temporary directory validation is unsupported on this platform")
}

/// Refuse setup on platforms without a supported execution backend.
#[cfg(not(unix))]
pub fn prepare_temporary(_path: &Path) -> Result<()> {
    bail!("no sandbox backend for this platform")
}

/// Build the hardened sandbox command, shared by real launches and doctor's probe.
/// Only standard I/O and descriptors explicitly owned by the backend survive exec.
/// The caller must keep the returned files alive until the command has started.
#[cfg(unix)]
pub(crate) fn confined(
    backend: &dyn Backend,
    policy: &Policy,
    argv: &[OsString],
    environment: ChildEnvironment,
) -> Result<SandboxCommand> {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    if argv.is_empty() || argv[0].is_empty() {
        bail!("missing command");
    }
    let mut prepared = backend.command(policy)?;
    #[cfg(target_os = "linux")]
    let gate = prepared.gate.as_ref().map(|gate| gate.installer());
    let command = &mut prepared.command;
    // Keep the File owners alive until exec, including when setup fails early.
    let preserved: Vec<i32> = prepared.files.iter().map(AsRawFd::as_raw_fd).collect();
    command.args(argv).env_clear().envs(environment);
    // Enumerate before pre_exec: no allocation, locks, or directory I/O in that
    // callback. lilbox is single-threaded and opens no inheritable file after this.
    let descriptors: Vec<i32> = fs::read_dir("/dev/fd")
        .context("cannot enumerate inherited file descriptors")?
        .map(|entry| -> Result<Option<i32>> {
            let entry = entry?;
            Ok(entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<i32>().ok())
                .filter(|fd| *fd > 2 && !preserved.contains(fd)))
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .flatten()
        // Skip the enumeration's own descriptor, which is closed by now. A spawning
        // caller could reuse its number for the pipe that reports a failed exec.
        .filter(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } != -1)
        .collect();
    // The gate's channel is still needed in the callback, and closes on exec.
    #[cfg(target_os = "linux")]
    let descriptors: Vec<i32> = descriptors
        .into_iter()
        .filter(|fd| gate.as_ref().is_none_or(|gate| gate.channel() != *fd))
        .collect();
    // SAFETY: the callback only invokes libc operations and reads preallocated
    // vectors. It must remain free of allocation, locks, and Rust buffered I/O.
    unsafe {
        command.pre_exec(move || {
            libc::umask(0o077);
            // Prevent secrets from being written into core dumps.
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            for fd in &descriptors {
                libc::close(*fd);
            }
            // Backend memfds start close-on-exec; only this allowlist is cleared.
            for fd in &preserved {
                if libc::fcntl(*fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            // Last, because it pauses some system calls until lilbox answers them.
            #[cfg(target_os = "linux")]
            if let Some(gate) = &gate {
                gate.install()?;
            }
            Ok(())
        });
    }
    Ok(prepared)
}

/// Replace lilbox with the sandbox launcher; success never returns to Rust. A gate
/// keeps lilbox running beside the launcher instead, and exits with its status.
#[cfg(unix)]
pub fn execute(
    backend: &dyn Backend,
    policy: &Policy,
    argv: &[OsString],
    environment: ChildEnvironment,
    loaded: &crate::config::LoadedProfile,
) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let mut prepared = confined(backend, policy, argv, environment)?;
    loaded.revalidate()?;
    let failure = || format!("failed to launch {} in sandbox", argv[0].to_string_lossy());
    #[cfg(target_os = "linux")]
    if let Some(gate) = prepared.gate.take() {
        return gate
            .supervise(&mut prepared.command, policy)
            .with_context(failure);
    }
    Err(prepared.command.exec()).with_context(failure)
}

/// Refuse to prepare a probe on platforms without a supported execution backend.
#[cfg(not(unix))]
pub(crate) fn confined(
    _backend: &dyn Backend,
    _policy: &Policy,
    _argv: &[OsString],
    _environment: ChildEnvironment,
) -> Result<SandboxCommand> {
    bail!("no sandbox backend for this platform")
}

/// Fail closed instead of falling back to ordinary process execution.
#[cfg(not(unix))]
pub fn execute(
    _backend: &dyn Backend,
    _policy: &Policy,
    _argv: &[OsString],
    _environment: ChildEnvironment,
    _loaded: &crate::config::LoadedProfile,
) -> Result<()> {
    bail!("no sandbox backend for this platform")
}
