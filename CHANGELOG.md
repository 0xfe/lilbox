# Changelog

## 0.6.0 — 2026-12-31

- On Linux, use `[[filesystem.private_directory]]` to give each launch a fresh
  writable directory. Choose which host files and subdirectories appear there
  and which can be changed. Other writes disappear when the sandbox exits.
- Fix startup for closed Linux profiles on hosts where `/run/docker.sock`
  points into a private Podman directory. The socket stays blocked.
- Fix Linux startup when the dynamic loader path contains nested symlinks.
- **Changed** — lilbox no longer bundles a `pi` profile. The installer preserves
  your existing `pi.toml`. For a new setup, follow the
  [pi configuration guide](docs/profiles.md#configure-pi).

## 0.5.1 — 2026-12-30

- Add `runtime.clipboard`, which opens or closes the desktop clipboard. It is on in
  `permissive`, as before, and now in `pi` on macOS, where copying failed with
  "Clipboard unavailable". Programs in these profiles can read what you copied.
  Linux cannot separate the clipboard from other desktop access and refuses to try.

## 0.5.0 — 2026-12-30

- Add `[filesystem.override]` with `allow_read`, `allow_write`, and `allow_sockets`
  to make exceptions to denies. An override must be at least as specific as the deny
  and come from the same or a later profile. Ordinary allows still never beat a deny,
  so existing profiles keep their meaning.
- lilbox's own configuration can never be overridden, and a symlink cannot carry an
  override to another path. Overrides that cannot work are errors.
- **Security:** on macOS, a sandboxed program can no longer create `.lilbox` with its own
  `profile.toml`, which the next launch would have trusted. An absent global
  configuration directory is protected in the same way.
- **Security:** a sandboxed program can no longer replace an existing granted directory,
  or its ancestors, with a symlink. The next launch then granted the link's target.
- **Security:** on macOS, programs in denied paths, or outside the grants of a closed
  profile, no longer run. Previously they ran inside the sandbox.
- Linux warns when a protected path is reached through a symlink that a program could
  replace.
- Add a bundled `pi` profile for the [pi coding agent](https://pi.dev): `lilbox -p pi pi`.
  An existing `pi.toml` in your configuration directory still wins. The installer now
  treats that name as shipped: it asks before replacing it, but
  `--overwrite-profiles` replaces it without asking.
- Explain overrides: `profile cani connect-socket PATH`, override findings in `check`,
  and override lists in `profile show`. `doctor` now also checks name resolution.
- Linux can open selected Unix sockets while `runtime.service_ipc = false` keeps all
  others closed, as on macOS. lilbox makes these connections from outside the sandbox.
  This needs Linux 5.9 or newer.
- **Security:** on Linux, `runtime.service_ipc = false` now also blocks datagram socket
  pairs. A program could use one to send to host sockets, including in `default`.
- Add a [Docker example](examples/docker.toml).
- Fix DNS on macOS for online profiles with `runtime.service_ipc = false` and for
  online closed profiles, including `default`. curl can now also read the system
  CA bundle through `/etc`.
- **Security:** filesystem denies on macOS now also block connections to Unix
  sockets below the denied path. Previously, `permissive` could reach gpg-agent.
- **Changed:** credential protection now blocks Docker engine sockets (Docker
  Desktop, OrbStack, Colima, Rancher Desktop, and `/run/docker.sock`). It also blocks
  agent sockets in protected directories, such as the 1Password SSH agent. To use one,
  name it in `filesystem.override.allow_sockets`.
- Stop warning about injection variables for unrelated keep patterns such as
  `*_API_KEY`, which also made `check --strict` fail.

## 0.4.4 — 2026-11-12

- Remove repetitive footer explanations from permission queries and doctor output.
- Refresh the website with a combined configuration/run guide, copyable agent
  prompt and command, clearer typography, and an outer-sandbox explanation.
- Restructure the development guide with task-focused sections, command examples,
  tables, and concise testing, release, installer, and deployment instructions.

## 0.4.3 — 2026-11-12

- Keep the coding-agent guide prompt in help only; ordinary launches print only
  their version, selected profile, and command.
- Add `profile list`, conservative profile-name suggestions, and local/global
  selection explanations in profile inspection and diagnostics.
- Add `doctor` with actual bounded sandbox startup, executable discovery,
  configuration trust checks, and failure-specific remedies.
- Explain blocked environment variables with matching filters, inherited drop
  sources, and exact-name profile repairs without exposing secret values.
- Add `init --project --extends NAME` to create a private local profile with
  atomic overwrite protection. Global profiles remain installer-managed.
- Document the commands and add portable and native host regression coverage.

## 0.4.2 — 2026-11-12

- Move profile installation into the installer. It copies the native profiles and
  agent guide directly from the checksum-verified archive; the CLI no longer
  provides a configuration-writing command.
- Preserve individual overwrite prompts, versioned alternatives, private file
  permissions, symlink protections, and support for older archive layouts.
- Simplify the completion screen to the installation paths, PATH reminder, and
  one coding-agent prompt. Remove the repeated guide messages.
- Update documentation and verify the packaged installer with offline downloads
  before running sandbox smoke tests.

## 0.4.1 — 2026-11-12

- Select `.lilbox/profile.toml` automatically from the working directory, unless
  overridden with `-p`. Show the selected profile path at startup and inspection.
- Support whole-name environment globs with `*` and `?`, including `*_API_KEY`.
- Ship separate macOS/Linux defaults extending `isolated`, with explicit coding
  tool, workspace, cache, agent-state, and network permissions. Existing installed
  profiles retain their settings until explicitly replaced.
- Validate profile ownership, permissions, and opened-file identity before launch.
  Expand credential-path protection, filter inherited proxy credentials, add
  independent service IPC controls, and provide `check --secrets` filename scans.
- Use `.lilbox/tmp` when the project directory exists, otherwise per-run Linux
  tmpfs or a private macOS directory. Support custom temporary paths; permissive
  uses system temp. macOS private directories persist after successful runs.
- Prompt separately for each installer profile/guide replacement, simplify
  profile inspection, and document project-local configuration for coding agents.
- Update rustix to 1.1.6 and add dependency advisory checks to CI and releases.

## 0.4.0 — 2026-11-11

- Linux now ignores deny paths absent at startup instead of restricting parent
  directory entries. Startup and checks summarize three ignored paths and the
  remainder count. Paths created later in the run may be accessible.
- Replace `--print-policy` with the indented, colored `policy` subcommand. Add
  `profile check`, `profile show --all --origins`, and read-only `profile cani`
  queries for paths, environment names, and networking.
- Move the open baseline into `permissive`; the shipped `default` inherits it.
  Both have embedded fallbacks. Existing standalone defaults remain valid.
- Bundle the agent customization guide in docs and install it as config AGENTS.md.
  Launches report the guide path. Installer upgrades prompt before
  replacing shipped profiles/guide; decline/no terminal writes versioned
  alternatives. `--overwrite-profiles` explicitly opts into replacement.
- Expand source comments, profile documentation, and regression coverage.
- Add the landing page and separate website/installer publishing workflows.

## 0.3.1 — 2026-11-08

- Add `just bump [VERSION]` and `just release [VERSION]` with stable-version
  validation and checks against existing local tags, remote tags, and GitHub
  releases. Version preparation updates the manifest, lockfile, README, and
  changelog; commit and push remain manual.
- Initialize missing starter profiles after binary installation without
  overwriting existing configs or symlinks. Show a colored box logo, config and
  executable locations, PATH setup, quick-start commands, and recovery guidance
  when profile installation fails.
- Test installation with real native binaries, including config preservation,
  custom config locations, failure recovery, terminal colors, and PATH quoting.

## 0.3.0 — 2026-11-08

- Start Linux sandboxes in a new session so interactive shells preserve their
  exit status instead of failing to restore a host terminal process group.
  Standard terminal I/O is retained; host terminal job control is unavailable.
- Add manually requested GitHub binary releases through `just release`, with
  native tests and verified archives for Apple Silicon/Intel macOS and
  ARM64/x86_64 Linux. Pushes and pull requests run CI without publishing.
- Add a curl-compatible installer with platform detection, SHA-256 verification,
  optional version/prefix selection, and atomic executable replacement. Linux
  release binaries use static musl; bubblewrap remains a system dependency.
- Rename local-only archive creation to `just package`.
- Show the embedded version in help and support `-v`, `-V`, and `--version`.
  Display the selected profile and escaped command on stderr before launching,
  with terminal colors respecting `NO_COLOR` and `TERM=dumb`.

## 0.2.0 — 2026-11-08

- Add Linux bubblewrap execution on x86_64 and aarch64, with private process/device
  views, filesystem denies, offline socket filtering, and fail-closed startup.
  Missing denied paths conservatively restrict directory entry changes in their
  nearest existing parent; `check` reports these restrictions.
- Add Linux system grants to starter profiles, Linux credential locations,
  host enforcement tests, CI coverage, and Linux release packaging.

- Add annotated example profiles for standalone, inherited, offline, and online
  configurations, with usage instructions and inclusion in release archives.

- Add recursive single-parent profile inheritance with explicit scalar overrides,
  additive lists, assignment merging, cycle/depth validation, and protection for
  every inherited configuration file.
- Add `lilbox check` and `lilbox -p NAME check`, with aggregated errors, conflict
  warnings, terminal-aware reporting, and `--strict` for warning-free checks.

- Fix native macOS root certificate discovery in online profiles, which could
  cause Codex HTTPS/WebSocket connections to fail with `UnknownIssuer`.
- Preserve inherited proxy and CA-bundle settings for permissive networking.
- Add offline native-certificate regression coverage while retaining direct
  private-keychain file protection and network-deny enforcement.

## 0.1.0 — 2026-09-19

- Initial macOS Seatbelt backend and portable policy/backend interface.
- Direct agent, shell, and command launch with native exit/signal behavior.
- Open and closed profiles, credential path protection, environment scrubbing,
  private temporary storage, and network allow/deny modes.
- Strict versioned TOML configuration and non-overwriting profile installation.
- Portable tests, macOS enforcement tests, Just recipes, CI, and release archives.
