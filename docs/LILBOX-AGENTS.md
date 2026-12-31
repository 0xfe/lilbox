# Configuring and using lilbox

lilbox runs commands under macOS Seatbelt or Linux bubblewrap. This guide is
installed as `AGENTS.md` beside the profiles by the installer.
Read this guide and edit profiles from outside the sandbox: the configuration
directory is protected from sandboxed commands.

## Guidelines

Treat profile edits as changes to the user's permissions. Make the smallest
requested change; never disable confinement to work around a failed launch.

When creating new configurations, unless specified otherwise, start by extending
the isolated configuration, and then examine the usecase or purpose and the current
environment (os, env vars, files, project, etc.) to determine the bare minimum
configuration needed to comfortably run the project.  After creating a new configuration,
explain it in a nice human readable way.

## Find and inspect configuration

Configuration comes from `--config-dir DIR`, then `$XDG_CONFIG_HOME/lilbox`, then
`~/.config/lilbox`. Run inspection commands from the intended working directory:

```sh
lilbox profile list
lilbox doctor
lilbox profile check
lilbox -p default profile show --origins
lilbox -p default profile show --all --origins
lilbox -p default policy
lilbox -p default profile cani read-path ~/.ssh/id_ed25519
lilbox -p default profile cani write-path ./output.txt
lilbox -p default profile cani connect-socket ~/.docker/run/docker.sock
lilbox -p default profile cani read-env ANTHROPIC_API_KEY
lilbox -p default profile cani network
```

`check` remains an alias for `profile check`; without `-p` it checks global profiles plus the local profile.
`show`, `policy`, `cani`, and launches use CWD/.lilbox/profile.toml when present,
otherwise default. An explicit `-p NAME` always selects the named global profile.
There is no parent-directory search; local `extends` names resolve globally.
Startup and `show` identify the selected source path. `list`, `show`, and `doctor`
explain why local or global policy was selected. Missing names get suggestions.
`--color auto|always|never` controls inspection colors. Auto respects NO_COLOR.
`show` abbreviates long lists; `--all` expands them. `--origins` labels inherited
values and list entries by source profile. Environment assignment values stay hidden.

`cani` is read-only static analysis, not an actual access probe. Exit status is
0 for allowed, 1 for denied/indeterminate/error. Supported questions are read-path,
write-path, execute-path, connect-socket, read-env, and network. Environment queries take a name,
not a secret value. Write queries cover content writes/ordinary creation, not
renames, atomic replacement, ACLs, or filesystem metadata operations. Runtime
special paths may return indeterminate. Execution still needs accessible libraries.

## Customize profiles

`default.toml` extends `isolated`: closed filesystem, online networking, explicit
coding-tool/cache/agent-state grants, and a small environment keep list.
`permissive.toml` is the explicit open option. `isolated.toml` is closed/offline.
These three starters have embedded fallbacks; the installer copies the native OS
configurations from the release archive.
Existing installed files retain their behavior until explicitly replaced.

For pi, create a profile for the installed launcher, Node runtime, and requested
provider. Resolve symlinks and inspect runtime library paths. Start from
`isolated` and keep executable code and extensions read-only. On Linux, use
a private directory for regular pi settings with per-run locks, or select a
separate agent directory. On macOS, grant the specific lock and session paths.
Expose saved logins when the user requests them. Verify both `pi --version` and
`pi --offline --list-models` inside the resulting profile. An existing
`pi.toml` remains usable, including as the parent of other profiles.
[Pi setup notes](https://github.com/0xfe/lilbox/blob/main/docs/profiles.md#configure-pi)

Create a project scaffold outside the sandbox:

```sh
lilbox init --project --extends isolated
```

Use `--extends default` when the requested workflow needs the online coding
starter. Creation refuses existing files/symlinks and validates the parent. Global
starter installation remains the installer's responsibility. Review the result.

`profile cani read-env NAME` names filters, overriding drops and their sources,
and shows the narrowest supported repair. Preserve existing keep entries. Drop
lists are additive; remove/narrow a matching rule at its source. Never write secret
values into a profile to work around filtering. Injection hooks have no override.

### When to use .lilbox

- Use `.lilbox/profile.toml` for permissions tied to one repository: extra tools,
  build directories, private project paths, or required environment variables.
- Use a global named profile for permissions shared across multiple repositories.
- Review local policy before launching in an unfamiliar checkout. It can widen the
  sandbox, and file ownership alone does not make its content trustworthy.
- Edit policy outside lilbox. Existing local/global sources and symlink targets
  are protected; Linux cannot protect a local policy that does not exist yet.
- Create `.lilbox/` and its reviewed policy before running an untrusted agent.
  Ignore `.lilbox/tmp/` in Git. Commit the profile only if its grants are suitable
  for every intended developer; never put secret values in it.
- A `.lilbox/` directory also selects persistent project scratch at `.lilbox/tmp`.
  Choose `runtime.temp_dir="private"` when runs must not share scratch.
- Keep profile files and parent directories owned by the user/root and not
  group/other writable. Do not add `--allow-shared-profiles` just to silence errors.
- If creating a .lilbox directory, then add it to .gitignore unless the user specifies otherwise.

```toml
version = 1
extends = "default"

[filesystem]
deny = ["~/Documents/PrivateProject"]

[environment]
keep = ["ANTHROPIC_API_KEY"]
drop = ["MY_COMPANY_*_TOKEN"]
```

Use a named profile (`work.toml`, then `lilbox -p work ...`) for task-specific
permissions. Scalars explicitly override parents; lists append/deduplicate and
cannot subtract inherited entries. Environment assignments merge by name.
Defaults apply after inheritance. Merely changing mode to closed does not reset
inherited networking or environment inheritance. Names contain ASCII letters,
digits, underscores, and hyphens; inheritance is one parent, at most 64 profiles.

Paths support absolute paths, `~/`, `${HOME}`, `${CWD}`, and paths relative to the
launch working directory. No globbing or `..`. Denies win over ordinary grants,
including symlink aliases; only [an override](#override-a-deny) makes an exception. Configuration and existing inherited sources are protected.
Write grants include read/execute-map access. `runtime.basic` enables ordinary
execution in closed mode. `runtime.temporary_directory=true` enables scratch and
sets TMPDIR/TMP/TEMP. `runtime.temp_dir` accepts `auto` (project scratch when
`.lilbox/` exists), `private`, `system`, or an expandable directory path.
Private means per-run Linux tmpfs or a fresh mode-0700 macOS directory. macOS
private directories persist at `~/.cache/lilbox/private/run-*`; remove completed
ones outside the sandbox only after their processes have stopped. Project and
explicit directories persist across runs; permissive uses system temp.

Environment keep/drop patterns support whole-name, case-insensitive `*` and `?`
globs: `*_API_KEY`, `LC_*`, or `*SECRET*`. Filesystem paths remain literal.
Environment inheritance removes likely secret names. Explicit keep can restore
credentials already present in the parent; injection hooks cannot be restored.
Drops override inherited/kept/set values, before mandatory launch normalization.
Prefer keeping a required credential by name over writing its value into TOML.
The shipped online default keeps ordinary proxy/CA settings. Inherited proxy URLs
with userinfo require `environment.keep_proxy_credentials=true`, even if kept.
`runtime.service_ipc=false` suppresses common Unix/desktop service access separately
from TCP/UDP. Filesystem denies also block Unix sockets below the path; the built-in
credential list covers Docker engine sockets, so Docker is unavailable by default.
Use an override for the one socket that is needed, not `service_ipc=true` alone.
macOS `runtime.keychain=false` blocks security services but can break
native public-trust discovery; Linux rejects that macOS-only restriction.
Online defaults retain native trust services. Never disable
TLS verification. Direct keychain-file denial does not block all service access.
`runtime.clipboard=true` opens the macOS clipboard for reading and writing. Ask the user
first: programs can then read copied passwords. Linux needs `service_ipc=true` for it.

### Override a deny

**Tightening is free; loosening needs `override`.** Use this table for an exception to
a built-in or inherited deny:

```toml
[filesystem.override]
allow_read    = ["~/.ssh/known_hosts"]            # one file, not all of ~/.ssh
allow_write   = []
allow_sockets = ["~/.docker/run/docker.sock"]     # connect to one Unix socket
```

- An override wins only if its path is the denied path or inside it, and it is in the
  same profile as the deny or in a child. Built-in rules count as the earliest profile.
- A plain `allow_read` or `allow_write` never beats a deny. Do not add one and expect it to.
- To close a path again, add an ordinary `deny` in a child.
- Do not set `protect_credentials=false` for one exception; it drops the whole list.
- lilbox's configuration directory and profile files cannot be overridden.
- Write the path inside the denied directory itself, not through a symlink. A link below
  the denied directory turns the override off; name the real path.
- An error means that the override cannot work. Fix the path; do not broaden it.

Ask the user before adding any override. **Docker access usually means access to all
host files**, because a container can mount any path. Say so when you propose it.

| Platform | `allow_sockets` |
| --- | --- |
| macOS | Works with `runtime.service_ipc=false`; keep it false. |
| Linux | Works with `runtime.service_ipc=false`; keep it false. Needs Linux 5.9+. Also makes the path readable. |

A later profile's `service_ipc=false` or `network="deny"` closes these sockets again.
Confirm the result with `profile cani read-path`, `write-path`, or `connect-socket`.

## Linux private directories

Use `[[filesystem.private_directory]]` when a program creates locks or caches
beside shared configuration. Set `path` to the existing directory and list
its existing immediate children under `read_only` or `read_write`. Unlisted
host entries are hidden. New names are private to the run. Share a writable
subdirectory for state that must persist. Private locks do not coordinate with
other launches or host processes. See the pi example in `docs/profiles.md`.

## Linux missing paths

Denied paths absent at startup are ignored for that run, with a console notice
showing at most three paths and a remainder count. lilbox does not create host
placeholders or make their parents read-only. Such names can be created/read later
if otherwise granted. An override whose target is absent also has no effect in that
run. Run `profile check` again after filesystem changes; strict
checks treat ignored denies as warnings. Existing denies remain masked and their
exposed ancestors protected against renaming. macOS retains future-path denies.

## Install, upgrade, and run

The installer copies shipped profiles and this guide from the verified release
archive. Rerun it to restore missing files or upgrade:

```sh
curl -fsSL https://mo.town/lilbox/install.sh | sh
```

Each existing shipped file gets its own overwrite prompt. Decline/no terminal
writes an inactive versioned alternative such as `default.toml.0.4.1`; existing
alternatives and custom named profiles are preserved. Review alternatives before
renaming them. The installer's `--overwrite-profiles` flag replaces shipped regular
files without prompts, refusing symlinks and non-regular destinations. Use that
flag only with the user's authorization.

```sh
lilbox codex
lilbox -p work claude
lilbox -p work pi
lilbox exec cargo test
lilbox shell
```

Put wrapper options before the target. Arguments are passed directly; use an
explicit shell for pipelines. The sandbox is not a VM or another user account.
Open mode allows ordinary files outside the working directory; closed mode only
grants what is configured. Standard I/O stays inherited. Inspect effective
permissions and run `profile check` after every edit. Use `check --secrets` when
reviewing a project for nested .env/key/credential filenames; it never reads
contents or adds deny rules automatically. Review false positives and skipped regions. Do not edit real credentials
as test fixtures, or change profiles from inside a sandbox to weaken a later run.
