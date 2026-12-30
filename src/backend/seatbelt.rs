//! macOS Seatbelt policy rendering and sandbox-exec command construction.
//! Explicit operation denies and ancestor protection preserve exclusions under grants.

use super::{Backend, SandboxCommand};
use crate::{
    config::{Mode, Network},
    policy::Policy,
    rules::{Effect, Region},
};
use anyhow::{Context, Result, bail};
use std::{
    collections::BTreeSet,
    fmt::Write,
    path::{Path, PathBuf},
    process::Command,
};

/// Stateless renderer for macOS's sandbox profile language (SBPL).
pub struct Seatbelt;

/// The one socket that macOS name lookup needs, open whenever networking is.
pub const RESOLVER_SOCKET: &str = "/private/var/run/mDNSResponder";

/// Encode a path as one SBPL string literal, never as executable policy text.
fn quote(path: &Path) -> Result<String> {
    let value = path.to_str().context("Seatbelt paths must be UTF-8")?;
    if value.chars().any(char::is_control) {
        bail!("control character in Seatbelt path");
    }
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// Emit one region's complete access, replacing anything set by its parents.
/// `executable` says whether readable regions may also run programs.
fn region(output: &mut String, region: &Region, executable: bool) -> Result<()> {
    let path = quote(&region.path)?;
    if region.denied {
        // Seatbelt resolves operation-specific rules ahead of a wildcard
        // parent such as file*. Match the explicit grant operation groups
        // too, so a broad allow_write cannot override a descendant deny.
        writeln!(
            output,
            "(deny file* file-read* file-read-metadata file-write* file-write-data file-write-unlink file-map-executable file-ioctl (subpath {path}))"
        )?;
        // connect(2) to a named socket is a network operation, so the file
        // rules above do not cover it.
        writeln!(
            output,
            "(deny network-outbound (remote unix-socket (subpath {path})))"
        )?;
        // Neither do they stop the kernel from running a program there.
        writeln!(output, "(deny process-exec* (subpath {path}))")?;
    }
    if region.read && executable {
        writeln!(output, "(allow process-exec* (subpath {path}))")?;
    }
    // A denied region is still readable or writable when an override won. The
    // explicit operations undo the matching ones denied by a parent region.
    if region.write {
        grant(
            output,
            "file-read* file-read-metadata file-write* file-write-data file-write-unlink file-map-executable",
            &region.path,
        )?;
    } else if region.read {
        grant(
            output,
            "file-read* file-read-metadata file-map-executable",
            &region.path,
        )?;
    }
    if region.socket {
        // Finding the socket needs metadata, but not the contents of anything.
        if !region.read {
            grant(output, "file-read-metadata", &region.path)?;
        }
        writeln!(
            output,
            "(allow network-outbound (remote unix-socket (subpath {path})))"
        )?;
    }
    Ok(())
}

/// List paths that must not be renamed or removed, only modified inside.
fn pinned(policy: &Policy) -> BTreeSet<PathBuf> {
    let mut pins = BTreeSet::new();
    for rule in &policy.rules {
        for path in rule.paths() {
            // Otherwise an agent could rename an allowed ancestor and access a
            // denied child under its new name, or put a prepared directory in its
            // place, with links that the next launch would follow for a grant.
            pins.extend(path.ancestors().skip(1).map(Path::to_path_buf));
            // Replacing a granted directory is also how it could become a link;
            // see `link_free`. Its rule misses the atomic swap that
            // renameatx_np(RENAME_SWAP) does, but this one does not. Files stay
            // replaceable, because programs save them by renaming a new copy.
            if rule.effect != Effect::Deny && path.is_dir() {
                pins.insert(path.clone());
            }
        }
    }
    pins.retain(|path| path.parent().is_some());
    pins
}

/// List absent directories that lilbox's own configuration would live in. Creating
/// one, or renaming a prepared one into place, would install a profile that the
/// next launch trusts, without ever touching the denied profile path itself.
fn uncreatable(policy: &Policy) -> BTreeSet<PathBuf> {
    policy
        .denies()
        .filter(|rule| rule.locked)
        .flat_map(|rule| rule.paths())
        .flat_map(|path| path.ancestors().skip(1))
        .filter(|path| path.symlink_metadata().is_err())
        .map(Path::to_path_buf)
        .collect()
}

/// List granted paths and their ancestors, where no symlink may be created. The
/// next launch resolves these paths again, so a planted link would make it grant
/// the link's target. This also covers granted paths that do not exist yet.
fn link_free(policy: &Policy) -> BTreeSet<PathBuf> {
    policy
        .rules
        .iter()
        .filter(|rule| rule.effect != Effect::Deny)
        .flat_map(|rule| rule.paths())
        .flat_map(|path| path.ancestors())
        .filter(|path| path.parent().is_some())
        .map(Path::to_path_buf)
        .collect()
}

/// Grant a subtree plus the ancestor metadata needed to traverse to that subtree.
fn grant(output: &mut String, operations: &str, path: &Path) -> Result<()> {
    writeln!(output, "(allow {operations} (subpath {}))", quote(path)?)?;
    // Traversal/getcwd metadata is necessary for a granted directory, but does
    // not grant listing or reading the contents of any ancestor.
    for parent in path.ancestors().skip(1) {
        writeln!(
            output,
            "(allow file-read-metadata (literal {}))",
            quote(parent)?
        )?;
    }
    Ok(())
}

impl Backend for Seatbelt {
    /// Combine the baseline, capabilities, grants, and overriding restrictions.
    fn render(&self, policy: &Policy) -> Result<String> {
        let mut output = String::from("(version 1)\n");
        output.push_str(match policy.mode {
            Mode::Open => "(allow default)\n",
            Mode::Closed => "(deny default)\n",
        });
        if policy.basic_runtime {
            output.push_str(include_str!("runtime.sb"));
        }
        match policy.network {
            Network::Allow => output.push_str("(allow network*)\n"),
            Network::Deny => output.push_str("(deny network*)\n"),
        }
        if !policy.service_ipc {
            // Deny named Unix endpoints even in open mode. Anonymous socketpairs
            // remain usable for communication between the target's own children.
            output.push_str("(deny network-outbound (remote unix-socket))\n(deny network-bind network-inbound (local unix-socket))\n");
            if policy.network == Network::Allow {
                // libSystem resolves names through this one Unix socket.
                writeln!(
                    output,
                    "(allow network-outbound (remote unix-socket (path-literal \"{RESOLVER_SOCKET}\")))"
                )?;
            }
            // Retain only directory lookup and online public-trust services.
            output.push_str("(deny mach-lookup (require-not (require-any (global-name \"com.apple.system.opendirectoryd.libinfo\")");
            if policy.network == Network::Allow {
                for service in [
                    "com.apple.mDNSResponder",
                    "com.apple.trustd",
                    "com.apple.trustd.agent",
                    "com.apple.SecurityServer",
                    "com.apple.securityd",
                    "com.apple.securityd.xpc",
                ] {
                    write!(output, " (global-name \"{service}\")")?;
                }
            }
            output.push_str(")))\n");
        }
        if policy.mode == Mode::Closed && policy.network == Network::Allow {
            // Metadata on these two symlinks only: the resolver socket is reached
            // through /var, and curl reads its CA bundle through /etc.
            output.push_str("(allow file-read-metadata (literal \"/var\") (literal \"/etc\"))\n");
            // DNS and native TLS trust lookup need system services as well as
            // sockets. securityd/SecurityServer serve public roots too; blocking
            // them causes rustls-native-certs to return an empty trust store.
            output.push_str("(allow mach-lookup\n  (global-name \"com.apple.mDNSResponder\")\n  (global-name \"com.apple.trustd\")\n  (global-name \"com.apple.trustd.agent\")\n  (global-name \"com.apple.SecurityServer\")\n  (global-name \"com.apple.securityd\")\n  (global-name \"com.apple.securityd.xpc\"))\n");
        }
        // Paths come after the network and IPC baselines so that a socket override
        // can replace them. Regions are parent-first and the last match wins.
        let executable = policy.mode == Mode::Open || policy.basic_runtime;
        let regions = policy.regions();
        for area in &regions {
            region(&mut output, area, executable)?;
        }
        for path in pinned(policy) {
            writeln!(
                output,
                "(deny file-write-unlink (literal {}))",
                quote(&path)?
            )?;
        }
        for path in uncreatable(policy) {
            writeln!(
                output,
                "(deny file-write-create (literal {}))",
                quote(&path)?
            )?;
        }
        for path in link_free(policy) {
            // Applies only to creating or renaming a symlink onto this exact path;
            // ordinary files and directories can still be saved there.
            writeln!(
                output,
                "(deny file-write-create (require-all (literal {}) (vnode-type SYMLINK)))",
                quote(&path)?
            )?;
        }
        // Online profiles must retain native certificate discovery. These
        // services cannot be denied wholesale while preserving that API.
        // Direct access to credential files remains governed by filesystem rules.
        if !policy.keychain || (policy.protect_credentials && policy.network == Network::Deny) {
            output.push_str("(deny mach-lookup\n  (global-name \"com.apple.SecurityServer\")\n  (global-name \"com.apple.securityd\")\n  (global-name \"com.apple.securityd.xpc\")\n  (global-name \"com.apple.security.agent\"))\n");
        }
        // Decide the clipboard last and in both directions, because the rules above may
        // allow or deny services wholesale. Without the read-only database of apps and
        // file types, macOS accepts a copy but does not share it outside the sandbox.
        // Neither service can start an app.
        output.push_str(if policy.clipboard {
            "(allow mach-lookup (global-name \"com.apple.pasteboard.1\") (global-name \"com.apple.lsd.mapdb\"))\n"
        } else {
            "(deny mach-lookup (global-name \"com.apple.pasteboard.1\"))\n"
        });
        Ok(output)
    }

    /// Supply SBPL as a single argument; the launch layer appends the target argv.
    fn command(&self, policy: &Policy) -> Result<SandboxCommand> {
        if !cfg!(target_os = "macos") {
            bail!("Seatbelt requires macOS");
        }
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            bail!("/usr/bin/sandbox-exec is unavailable; refusing to run unsandboxed");
        }
        let mut command = Command::new("/usr/bin/sandbox-exec");
        command.arg("-p").arg(self.render(policy)?).arg("--");
        Ok(command.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Treat quotes/backslashes as path data and reject control characters entirely.
    #[test]
    fn escaping_prevents_policy_injection() {
        assert_eq!(
            quote(Path::new("/tmp/a\" (allow default) \\b")).unwrap(),
            "\"/tmp/a\\\" (allow default) \\\\b\""
        );
        assert!(quote(Path::new("/tmp/a\n")).is_err());
    }
}
