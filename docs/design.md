# lilbox design and implementation

lilbox launches an existing agent, program, or interactive shell under an
operating-system sandbox. The implementation is a Rust CLI with macOS Seatbelt
and Linux bubblewrap backends. It does not install agents, modify their permission
settings, or act as a network proxy. Bubblewrap constructs a mount namespace.

This document describes the current implementation. [profiles.md](profiles.md)
is the detailed permissions reference; [README.md](../README.md) provides the
quickstart. See [security.md](security.md) for user-facing security boundaries and
[development.md](development.md) for testing and releases.
[plan.md](../plan.md) records implementation history and verification.
Source links in these documents refer to the repository checkout.

## Goals and boundaries

- Make `lilbox codex`, `lilbox claude`, `lilbox shell`, and
  `lilbox exec <program> [args...]` straightforward to use.
- Provide a closed coding default with explicit workspace/tool/state grants,
  usable networking/TLS, and filtered proxy settings. Keep permissive opt-in.
- Offer a closed mode whose filesystem and runtime grants are explicit.
- Preserve command arguments, terminal behavior, signals, and exit status.
- Separate portable policy from OS enforcement so more backends can be added.
- Reject invalid configuration or unavailable enforcement; never retry a failed
  launch outside the sandbox.

Open mode is a deny list, not workspace confinement or comprehensive secret
isolation. Closed mode is only as narrow as its configured grants. In particular,
the working directory is a grant root, not a detected Git repository root.

## Module responsibilities

| Component | Responsibility |
| --- | --- |
| [src/main.rs](../src/main.rs) | Clap CLI, embedded version, profile selection, launch context, command selection, startup display, error reporting. |
| [src/config.rs](../src/config.rs) | Strict TOML schema, recursive inheritance/merge, dependency tracking. |
| [src/policy.rs](../src/policy.rs) | Portable policy, credential paths, expansion and filesystem alias resolution. |
| [src/policy.rs](../src/policy.rs) | Path expansion and symlink resolution, built-in credential list, and collection of rules from each profile layer. |
| [src/rules.rs](../src/rules.rs) | Rule precedence, override validation, and compilation to parent-first regions. |
| [src/check.rs](../src/check.rs) | Read-only discovery, configuration diagnostics, precedence analysis, report output. |
| [src/profiles.rs](../src/profiles.rs) | Global profile inventory, spelling suggestions, and atomic project scaffold creation. |
| [src/doctor.rs](../src/doctor.rs) | Bounded real startup probe, configuration trust, and executable diagnostics with remedies. |
| [src/discovery.rs](../src/discovery.rs) | Optional bounded filename-only project-secret inventory. |
| [src/display.rs](../src/display.rs) | Terminal-safe colors, abbreviated notices, and native policy indentation. |
| [src/inspect.rs](../src/inspect.rs) | Effective profile display with origins and static capability queries. |
| [src/environment.rs](../src/environment.rs) | Child environment filtering, normalization, shell startup flags. |
| [src/backend/mod.rs](../src/backend/mod.rs) | Backend interface and current-platform selection. |
| [src/backend/seatbelt.rs](../src/backend/seatbelt.rs) | Seatbelt rendering and `sandbox-exec` command construction. |
| [src/backend/bubblewrap.rs](../src/backend/bubblewrap.rs) | Linux mount planning, validation, read-only diagnostics, and bubblewrap command construction. |
| [src/backend/bubblewrap/seccomp.rs](../src/backend/bubblewrap/seccomp.rs) | Native-ABI syscall filtering for Linux x86_64/aarch64. |
| [src/backend/bubblewrap/gate.rs](../src/backend/bubblewrap/gate.rs) | Opens selected Unix sockets from outside the sandbox while all others stay blocked. |
| [src/backend/runtime.sb](../src/backend/runtime.sb) | Explicit basic runtime capability bundle for closed profiles. |
| [src/trust.rs](../src/trust.rs) | Descriptor-backed profile identity, owner/mode checks, and pre-exec revalidation. |
| [src/temporary.rs](../src/temporary.rs) | Read-only scratch selection and per-launch allocation. |
| [src/launch.rs](../src/launch.rs) | Scratch directory validation, process hardening, Unix process replacement. |
| [profiles/](../profiles/) | Embedded permissive/default/isolated/pi profiles; the agent guide is bundled from docs/. |
| [tests/support/precedence.rs](../tests/support/precedence.rs) | Real-sandbox precedence tests shared by both backends, with an independent statement of the rule. |
| [tests/support/gate.rs](../tests/support/gate.rs) | Linux socket gate tests: real clients, attempts to reach other sockets, races, and signals. |

The library exposes these modules; the binary coordinates them. `anyhow` carries
contextual errors, Clap parses arguments, Serde/TOML parse configuration, `tempfile`
provides private temporary storage, and `libc` supplies Unix launch operations. `Cargo.lock`
is tracked because lilbox is an application.

## Discovery, setup, and diagnostics

- `profile list` enumerates global names plus embedded starters and the CWD-local
  path, then uses the same selection resolver as launch. `LoadedProfile` retains
  the precedence reason for list/show/doctor. Suggestions never alter selection.
- `init --project` validates the parent, stages a complete mode-0600 TOML file,
  and uses `persist_noclobber` to publish it. Existing entries and directory
  symlinks fail. Global file installation remains in `install.sh`.
- `doctor` re-enters the current executable with an empty environment and disposable
  HOME/CWD/config, selecting embedded isolated policy and `/usr/bin/true`. This
  uses ordinary launch hardening and backend descriptor ownership. File-backed
  stderr avoids pipe deadlock; timeout kills/reaps the child; temporary files are
  removed when the probe finishes. Configuration/executable checks are independent.
  A name-resolution check runs in the selected online profile on macOS; Linux checks
  that `/etc/resolv.conf` is readable.
- Environment queries use the launch filter with a sentinel, report matching rules
  and provenance, and suggest exact-name changes. No environment values are logged.

## Launch flow

```mermaid
flowchart TD
    CLI[Parse CLI] --> Action{Action}
    Action -->|No command| Help[Print help and exit]
    Action -->|Run or print policy| Config[Load and validate profile]
    Config --> Policy[Expand paths and resolve policy]
    Policy --> Env[Build sanitized environment]
    Env --> Backend[Select OS backend]
    Backend --> Inspect{Print policy?}
    Inspect -->|Yes| Print[Render native policy and exit]
    Inspect -->|No| Prepare[Select command and prepare scratch directory]
    Prepare --> Summary[Print version, profile, and command to stderr]
    Summary --> Harden[Clear environment, close extra FDs, set limits]
    Harden --> Exec[Replace process with sandbox launcher]
    Exec --> Child[Run target under inherited OS restrictions]
```

1. With no command, help is printed successfully before
   requiring configuration or a backend. Help and `-v` / `--version` (also `-V`)
   show the package version embedded at compile time from `Cargo.toml`.
2. `HOME` must be present and absolute. The configuration directory comes from
   `--config-dir`, otherwise nonempty absolute `XDG_CONFIG_HOME` plus `/lilbox`,
   otherwise `~/.config/lilbox`. Relative `--config-dir` paths use the launch CWD.
3. `check` (also `profile check`) analyzes configurations without executing a
   sandbox or creating scratch storage. It requires no OS execution backend.
4. Explicit `-p` selects a global profile; otherwise CWD/.lilbox/profile.toml
   takes precedence over default. No ancestor-directory search occurs. Local
   parents resolve globally. Load and validate the selected profile, resolve
   paths, protect the config
   directory and every inherited profile file, and build the child environment.
5. Backend selection succeeds on macOS and Linux. `policy` prints
   resolved native rules without launching a command or creating scratch storage.
   It uses indentation and terminal-aware color. `profile show` explains access,
   with `--all` and `--origins` for detail. `profile cani` answers static capability
   queries. These validate configuration/environment settings without asking the
   kernel to compile or enforce the rendered policy. Linux snapshots absent deny
   paths out of the effective policy and prints a capped ignored-path notice.
6. A launch selects the command, prepares scratch storage if requested, prints and
   flushes a startup summary to stderr, and invokes the backend command with the
   sanitized environment. The summary shows the embedded version, selected profile
   name and source path (or embedded fallback), and actual command including shell startup flags. Complex arguments are
   quoted and terminal controls/non-UTF-8 bytes escaped for display only. Color
   requires a stderr terminal, no `NO_COLOR`, and a TERM other than `dumb`.
   The customization-guide prompt appears only in help. Inspection and configuration
   commands have no startup banner.
7. On Unix, `CommandExt::exec` replaces lilbox with
   `/usr/bin/sandbox-exec -p <policy> -- <program> <args...>` or
   `/usr/bin/bwrap <mount/namespace/filter arguments> -- <program> <args...>`.

The policy is an argument, not a persistent generated profile file. The command
and arguments are `OsString`s; no shell command is assembled. Non-UTF-8 command
arguments are preserved. Policy paths must be UTF-8 because they become Seatbelt
source text.

Wrapper options belong before the command. External subcommands support arbitrary
agent/executable names; `exec` also permits names that collide with lilbox commands.
Arguments after the executable belong to it. Pipelines and expansion require an
explicit shell, for example `lilbox exec /bin/sh -c 'echo hello | cat'`.

## Configuration model

Profile files may declare `extends = "NAME"` to inherit one parent. Without this
field they are standalone.
The schema requires `version = 1`. Unknown fields in every configuration table,
unknown enum values, and unsupported versions are errors. Profile names contain
1–64 ASCII letters, digits, underscores, or hyphens; path traversal is rejected.

`default`, `isolated`, `permissive`, and `pi` have embedded fallbacks only when
genuinely absent. Default and pi extend isolated. The binary embeds native files from
`profiles/macos/` or `profiles/linux/`; permissive is shared. Invalid files,
dangling symlinks, unsafe permissions, and unreadable sources fail.

Profile installation belongs to the shell installer. It copies native profiles
and the agent guide from the verified release archive, with per-file overwrite
choices and inactive versioned alternatives. Custom named profiles are not part
of its write set. Updating only the executable changes embedded fallbacks and
shared enforcement rules; it does not replace active TOML files.

`Mode`, `Network`, and an ordered list of path rules form the portable policy. Each
rule keeps its written path, resolved path, and profile layer. See
[rule precedence](#rule-precedence-and-regions). The environment
is constructed separately as a `BTreeMap<OsString, OsString>`.

### Resolution and merge

`config::load_resolved` returns a `LoadedProfile` containing the effective typed
profile, the dependency names, every source path, and validated raw source
documents in base-to-child order. Origins use the last explicit scalar/map-key
assignment or first introduction of a deduplicated list item. Schema defaults
and built-in filesystem/environment restrictions are labeled separately.
Resolution validates each file with the strict Serde schema, then retains its
TOML value without schema defaults for merging. This avoids mistaking an omitted child boolean
for an explicit `false`, or injecting mode-dependent defaults before the final
mode is known. `version = 1` is mandatory in each file.

A depth-first resolver tracks descriptor-derived file targets. Repeated
names/targets are dependency cycles; error contexts show the chain. A 64-profile
limit bounds recursion, including hard-link or otherwise unusual aliases. Invalid
parent names cannot escape the configuration directory through path traversal.
Symlinked files are intentionally supported. Only genuinely absent shipped profile files
use their embedded fallbacks, including when it is a parent.

Merge tables recursively, append arrays with stable exact-value deduplication,
and replace scalar values with explicit child values. Remove `extends` before
merging. `environment.set` is a table, so individual exact-name child assignments
replace the same parent keys. Empty arrays/tables do not remove inherited entries.
Only then deserialize the merged value into `Profile` to apply schema defaults.
Single inheritance avoids ambiguous precedence between unrelated parents.
`config::parse` remains a standalone-document helper and rejects `extends` without
a configuration directory.

`LoadedProfile::policy` combines portable policy resolution with path protection
for every contributing source file. Both launch and check use this method, so an
inherited parent symlink cannot expose a writable policy file outside the config
directory. On Linux, missing denies are removed after all source protection has
been added; the ignored canonical paths are retained for notices and inspection.
Environment validation is shared between `environment::build` and the checker.

### Profile trust and source identity

`trust::Source` opens each source once with close-on-exec/nonblocking flags and
requires a regular file. It records fstat owner/mode/device/inode, size, and
modification/change timestamps. The protected path comes from macOS `F_GETPATH`
or Linux `/proc/self/fd`, not a second source-path canonicalization.

- Check lexical and target ancestors for trusted ownership and writable modes.
- Allow root-owned sticky ancestors, but not a shared-writable policy directory.
- Retain source descriptors until exec; compare descriptor/path/target identities
  after reading, during policy resolution, and immediately before exec.
- Reject newly appeared files after embedded fallback selection.
- `--allow-shared-profiles` bypasses owner/mode checks only, not identity checks.

This reduces accidental shared-policy exposure and detectable replacement races.
It does not make content from an unfamiliar repository trustworthy or defeat a
malicious same-UID process. General filesystem TOCTOU/hard-link limits remain.

### Static configuration analysis

`check --secrets` optionally walks CWD for secret-looking filenames. It does not
read contents or modify policy. Generated directories and symlink directories are
excluded explicitly; entry/depth limits and I/O errors mark an incomplete scan.


`check::analyze` discovers global `*.toml` files in sorted order and includes all
four embedded starters plus CWD/.lilbox/profile.toml, or accepts explicit `-p`. Each selected profile is resolved
independently; an invalid profile does not prevent checking the others. Invalid
filenames, unreadable files, missing dependencies, schema errors, and cycles become
errors. An unresolvable dependency prevents effective-policy checks for that chain.
Within a resolved profile, all configured path entries and environment settings
are validated independently to collect multiple errors. TOML schema errors include
the source path and line. A directory-enumeration failure aborts discovery.

The analyzer compares resolved path aliases with explicit/built-in/configuration
denies. Grants fully shadowed by a deny produce warnings; broader grants with denied
children produce informational exclusions, because those are common intentional
policies. Overrides that have no effect are reported too. Environment pattern intersections are compared case-insensitively with
the same whole-name `*`/`?` glob semantics used at launch. A bounded product-state
search detects pattern intersection, including suffix/prefix overlap. It reports ineffective
keeps, dropped assignments, reserved launch variables, suspicious closed-runtime
combinations, broad root/system grants, inaccessible CWD/scratch, and unsafe existing
scratch storage. Intentional child scalar and assignment overrides are not errors.

The checker prints source chains and effective scalar settings, not assignment
values in semantic diagnostics. It does not enumerate or print the parent process's
environment. Terminal controls in report text are escaped. Colors require a terminal,
no `NO_COLOR`, and a TERM other than `dumb`, unless `--color always|never`
overrides the choice; glyphs and severity labels remain in
redirected output. Errors return status 1, warnings return 0 unless `--strict` is
used. CLI argument errors retain Clap's status 2.

On macOS/Linux, check validates native rendering and launcher presence. Linux
also warns about ignored absent denies (three paths plus a remainder count). On other systems,
portable configuration analysis works with an unsupported-execution warning.
It never starts a process or modifies configuration/scratch storage. It cannot
prove kernel enforcement, verify TLS connectivity or certificate contents, or
statically determine all resources an arbitrary executable will need. Relative
paths and aliases are evaluated from the current HOME/CWD, just as at launch.

## Filesystem resolution and precedence

Paths support `~`, `${HOME}`, `${CWD}`, their slash-prefixed descendants, absolute
paths, and launch-directory-relative paths. There is no glob engine, arbitrary
environment expansion, or `~otheruser` lookup. Empty paths, control characters,
non-UTF-8 paths, and `..` components fail. Rejecting `..` avoids changing its
meaning when a preceding component is a symlink.

For each path, the resolver keeps the normalized lexical spelling and its
canonical spelling. For a nonexistent descendant, it canonicalizes the nearest
existing ancestor and appends the remaining components. A dangling symlink or
other resolution error fails rather than weakening the policy. This covers aliases
such as `/tmp` and `/private/tmp`, as well as existing user-created symlinks.

Linux private directory declarations resolve to a tmpfs root and ordinary rules
for their selected children. The mount planner places each tmpfs after its
ancestors and before child binds. It opens selected sources with `O_PATH`,
checks their type and descriptor path, and passes the descriptors to bubblewrap.
Ancestor grants and the open baseline stop at this boundary. Denies and locked
configuration paths still participate in the usual masking pass.

In closed Linux profiles, bubblewrap recreates each symlink in its canonical
parent directory. A grant can traverse several package links before reaching a
file, even when the containing package tree is outside the grants.

For the built-in Linux engine socket, an inaccessible symlink target can be
excluded by closed mounts and the Unix socket filter. This check includes
scratch storage and both spellings of grants. Other lookup failures propagate
with the protected path in the diagnostic.

The effective deny set includes the profile's `filesystem.deny`, the built-in
credential list when enabled, the selected configuration directory, and the
selected profile and every ancestor profile's resolved target. Protecting an
individually symlinked
profile prevents modifying its target outside the protected config directory.

### Rule precedence and regions

[src/rules.rs](../src/rules.rs) decides every path conflict, for enforcement and for
`cani`. Neither backend has its own precedence logic.

**The rule:** an override beats a deny only if it is at least as specific and comes
from the same or a later layer. Every other deny beats every grant. See the
[examples](profiles.md#rule-precedence).

| Layer | Source |
| --- | --- |
| 0 | Built-in credential rules, scratch storage, and configuration protection. |
| 1 | Root profile of the `extends` chain. |
| 2 and up | Each child, up to the selected profile. |

- Path lists are therefore resolved per profile, not from the merged list.
- `network` and `service_ipc` also remember the last layer that set them. A later
  restriction closes a socket that an earlier layer opened.
- Configuration rules are **locked**: no override beats them.
- An exact tie in one layer is an error, so list order never matters.

**Symlink safeguard.** Following symlinks must not change where an override lies below
its deny. For example, with `deny = ["~/.ssh"]` and `~/.ssh` linked to `~/dot/ssh`:

| Override | Resolves to | Result |
| --- | --- | --- |
| `~/.ssh/known_hosts` | `~/dot/ssh/known_hosts` | Applies. Only the denied path is a link. |
| `~/.ssh/known_hosts` | `~/dot/ssh/id_ed25519` | Inert. A link below the deny redirected it. |
| `~/.ssh/known_hosts` | `~/Documents/x` | Inert. |

- Otherwise a sandboxed program could swap a reopened path for a link, and the next
  launch would reopen the link's target.
- An inert override grants nothing.

**Letter case.** On macOS, denies match without regard to case, because `~/Vault` and
`~/vault` may later name the same directory. Existing paths already use their real case.
Different Unicode forms of a path that does not exist yet are not matched.

**Regions.** `Policy::regions` compiles the rules for enforcement:

1. Collect every rule path, in both spellings, and sort parents first.
2. Compute the effective read, write, and socket access at each path.
3. The backend applies the regions in order. Each one replaces its parent's access.

No rule starts between two regions, so the result is exact for every path.

### Native filesystem rules

On macOS:

- Regions become rules in parent-first order, because the last matching rule wins.
- Read grants emit `file-read*` and `file-map-executable` for each subtree.
- Write grants also emit `file-write*`; write access therefore includes reading
  and executable mapping.
- Each grant includes `file-read-metadata` on its ancestors, permitting traversal
  and `getcwd` without granting recursive reads of those ancestors.
- Denies include `file*` plus the explicit read, metadata, write, write-data,
  unlink, executable-map, and ioctl operations used by grants. This is intentional:
  a broad `file*` deny alone can lose to a more specific operation grant.
- Each deny also emits `network-outbound` for Unix sockets below the path. Seatbelt
  checks connecting to a named socket as a network operation, not a file operation.
- A socket override therefore grants `network-outbound` and path metadata, but no
  file reads.
- Ancestors of every rule's path also deny `file-write-unlink`. Renaming one could
  expose a denied descendant under a new name, or put a prepared tree in its place.
- Denied regions deny `process-exec*`, because the kernel can run a program that the
  sandbox may not read. Closed mode allows it only in readable regions.
- Absent parents of lilbox's own configuration deny `file-write-create`. Otherwise a
  program could install `.lilbox` with its own `profile.toml` for the next launch.

Paths are rendered with Seatbelt string escaping for quotes and backslashes.
Control characters are rejected. Denies win over ordinary grants; only a qualifying
override makes an exception.

Resolution is a launch-time snapshot. It does not eliminate pre-existing hard-link
aliases or races caused by an unsandboxed process changing the filesystem.

Ordinary grants follow links that exist at launch. Seatbelt therefore stops programs
from planting one for the next launch: no symlink may be created at a granted path or
its ancestors, and granted directories cannot be renamed. Some gaps remain; see
[symlinks in granted directories](security.md#symlinks-in-granted-directories).

## Seatbelt backend and runtime

The backend begins with `(version 1)`, followed by `(allow default)` for open mode
or `(deny default)` for closed mode. It adds the optional basic runtime bundle,
filesystem grants, network rules, and explicit restrictions. There is no raw SBPL
configuration escape hatch.

`runtime.basic` is an explicit capability bundle rather than an automatic
exception to closed mode. It enables execution/fork, same-sandbox signals and
process information, sysctl reads, directory-service lookup, root-directory
reads, selected devices, and terminal/PTY operations. It does not grant all system
libraries, arbitrary Mach services, or the home directory. The exact operations
and paths are listed in [profiles.md](profiles.md#basic-runtime-grants).

The shipped system read grants deliberately use `/System/Library` and
`/System/Cryptexes`, not all of `/System`. `/System/Volumes/Data` provides an alias
to the writable data volume and must not become an accidental broad grant.

### Networking and native trust

`Network::Allow` emits `(allow network*)`; `Network::Deny` emits
`(deny network*)`. There are no endpoint, port, DNS-name, or proxy constraints.
The default permits ordinary HTTPS and WebSockets; explicit environment keep
globs preserve ordinary proxy/CA settings. Proxy userinfo requires an opt-in.

macOS TLS clients may load public roots through SecurityServer/securityd.
Blocking those services caused the system trust-domain query used by
rustls-native-certs to fail and led to `UnknownIssuer` errors. Consequently:

- Online open profiles with `runtime.keychain=true` leave native trust services
  available through their permissive baseline.
- Online closed profiles explicitly grant DNS, trustd, and securityd-related Mach
  lookups. Filesystem and runtime grants still determine which applications and
  additional CA bundles work.
- Online profiles allow the one resolver socket, `/private/var/run/mDNSResponder`,
  even with `runtime.service_ipc=false`. The Mach lookup alone does not resolve names.
- Online closed profiles allow metadata reads on the `/var` and `/etc` symlinks. The
  resolver uses the first; curl reads `/etc/ssl/cert.pem` through the second.
- Offline profiles with credential protection explicitly deny common credential
  service lookups. Closed mode also denies ungranted services by default.

`runtime.service_ipc=false` independently denies named Unix socket operations and
Mach lookups outside the directory/DNS/public-trust exceptions, apart from the
resolver socket above. Anonymous child IPC
is not a service endpoint. `runtime.keychain=false` also denies security services,
including when online; this explicit choice can break native TLS discovery.

`runtime.clipboard` decides the Mach service `com.apple.pasteboard.1` in a final rule after
all others. Opening it also allows `com.apple.lsd.mapdb`, the read-only database of apps
and file types. Without that, macOS keeps copies private to the sandbox.

Like sockets, the clipboard remembers its layer, so that a later `service_ipc=false`
closes it. The Linux backend rejects settings that would need to separate the clipboard
from other desktop access.

Private-keychain files remain on the filesystem deny list. Permitting the native
services does permit service-mediated keychain operations subject to macOS's own
authorization; it is not a guarantee that no keychain item can be accessed.
lilbox never fixes TLS by disabling certificate verification or replacing roots.

## Linux bubblewrap backend

[The Linux permissions section](profiles.md#linux-bubblewrap-permissions) defines
the platform differences. The backend shares resolved paths and environment rules
with Seatbelt, and uses an absolute `/usr/bin/bwrap` path. Missing launchers or
namespace/filter setup failures never fall back to direct execution.

Open mode binds the host root read/write. Closed mode starts from bubblewrap's
empty root and mounts existing canonical grant roots, preserving lexical symlink
components such as `/lib -> usr/lib`. Write grants dominate read grants. Existing
grant roots and visible deny ancestors are combined in one parent-first mount
order so an ancestor bind cannot undo a child grant or rename pin. Runtime mounts
replace `/proc`, `/dev`, and `/sys`; explicit paths inside those trees are rejected.
Closed mode requires basic runtime and remounts the synthetic root read-only.

Private Linux scratch is a mode-0700 tmpfs at `/tmp/lilbox`. Its path is excluded
from host bind grants; the synthetic mount participates in parent-first ordering.
Child grants remain visible, and no host scratch directory is created. This avoids
exposing a host directory merely because it shares the private mount pathname.

Regions are applied parent-first, in one order with the grants:

- An existing denied path becomes an inaccessible, read-only empty directory or file.
- A path reopened by an override is mounted again on top of that mask.
- A deny inside a reopened path is masked again.
- A rule whose path is absent at startup needs no mount: its nearest existing parent
  decides. Mounting it would create a file on the host.
- Existing ancestors of every rule's path are mounted too, so they cannot be renamed.
- Visibility is the only control per path, so a socket override also makes the path
  readable. With `service_ipc=false`, the [socket gate](#linux-socket-gate) decides instead.

Missing denies are ignored at startup and do
not pin or restrict their parents. The effective Policy records ignored paths for
the startup/check/show notice; files created later during the run may be accessible
under other grants. The mount planner also omits any exclusions absent when mounts
are planned. No host placeholders are created. Check and policy rendering remain
read-only. Missing grants are omitted or use `--bind-try`; launch prepares the
configured scratch directory before planning its mounts.

The backend emits a classic BPF seccomp program for x86_64 or aarch64. Other ABIs
and x32 syscall numbers are rejected. Both modes deny namespace/mount operations,
process-memory/ptrace access, keyrings, BPF, io_uring, open-by-handle, and terminal
injection. Blocking io_uring prevents its socket operations bypassing seccomp.
Namespace flags on clone are blocked; clone3 returns ENOSYS for ordinary clone
fallback. Offline mode adds a network namespace and denies socket/socketpair,
except route-netlink needed by bubblewrap's loopback setup within that namespace.
Online mode keeps the host network namespace and socket access. No CA replacement
or TLS-verification bypass is involved.

Filter and empty-mask payloads are anonymous memory files. Their owning File
objects live through process replacement; only those descriptors are exempt from
inherited-descriptor closing. Each file mask gets its own descriptor because
bubblewrap consumes it. Rendering shows descriptor placeholders and a filter
summary. The launch still passes arguments directly, never through a shell.

### Linux socket gate

Seccomp filters cannot read the path given to `connect`. When `service_ipc=false` and an
override opens a socket, a second filter pauses two system calls until lilbox answers:

| Call | Answer |
| --- | --- |
| `socket(AF_UNIX)` | A stand-in: one end of a dead socket pair. Only stream sockets. |
| `connect` on a stand-in | lilbox resolves the path, asks `Policy::region`, connects its own socket, and puts it in the stand-in's place. |
| `connect` on anything else | Continues in the kernel. |

Why this is safe:

- A program can change its arguments after lilbox reads them. This does not matter:
  - lilbox uses its own copy of the path, and never lets the kernel read it again.
  - A stand-in counts as connected, so the kernel refuses to connect it elsewhere.
  - No process inside ever holds a Unix socket that is still unconnected.
- That last rule needs the other filter to block datagram pairs and `io_uring`, which
  could create or connect sockets without the paused calls. Keep these together.
- The path is resolved, checked, opened without following links, and then connected
  through the opened file.
- The bubblewrap filter allows `socket(AF_UNIX)` only if the gate is present. The kernel
  fails paused calls when lilbox is gone.

Process model:

- lilbox starts bubblewrap as a child instead of replacing itself. The child installs the
  gate filter before `exec`, and sends the kernel's listener to lilbox.
- lilbox must stay an ancestor of the sandbox. Linux may otherwise forbid reading the
  requested path from the caller's memory.
- It forwards termination signals and exits with bubblewrap's status. Bubblewrap is
  killed if lilbox dies.
- `doctor` closes selected sockets for its probe, so it needs no gate.

## Environment construction

The launcher clears the inherited environment and installs only the constructed
map. Processing is ordered:

1. Validate `keep`/`drop` globs and `set` assignments. Globs allow ASCII names,
   `*` anywhere, and `?`, with a 256-byte limit. Match the whole name; no regexes.
2. Include inherited variables if explicitly kept, or if inheritance is enabled
   and their names are not sensitive. Discard non-UTF-8 names. Comparisons use
   ASCII uppercase, but retained names/values preserve their original spelling.
3. Remove runtime injection variables unconditionally; `keep` cannot restore them,
   and attempting to `set` them is an error.
4. Drop inherited proxy URLs with userinfo unless `keep_proxy_credentials=true`.
   Apply explicit `set` assignments, case-insensitive drops, and disabled-service
   environment restrictions. No proxy value is printed.
5. Normalize mandatory launch context: HOME, PWD, PATH, and `LILBOX=1`. Drop
   relative/empty PATH entries, exact CWD entries, and entries containing `..`.
   A missing PATH gets `/usr/bin:/bin:/usr/sbin:/sbin`; a supplied PATH that becomes
   empty after filtering stays empty.
6. Remove TMPDIR/TMP/TEMP, then set all three to the scratch directory when enabled.
   Remove OLDPWD.

Because normalization follows `drop`, mandatory context variables can reappear
after a drop. `keep` does not synthesize absent variables. `set` can explicitly
provide a sensitive value but should not be used to store secrets in profiles.
Neither environment variables nor executable search paths grant filesystem access.
See [profiles.md](profiles.md#environment-rules) for the exact filter inventory.

### Interactive shells

The shell is selected from the parent's nonempty `SHELL`, otherwise `/bin/zsh` on macOS or `/bin/sh` on Linux,
before environment filtering. Its path must be absolute. Zsh gets `-f -i`, Bash
gets `--noprofile --norc -i`, Fish gets `--no-config -i`, and Sh/Dash/Ksh get `-i`
with environment startup hooks scrubbed. Other shells require explicit `exec`.

These defaults reduce accidental secret reloading from user rc files. System-wide
startup files can still run, and extra shell arguments can change startup behavior.
The wrapper adds no agent-specific bypass flags or nested-sandbox adjustments.

## Process lifecycle and scratch storage

`temporary::select` computes scratch semantics without side effects. Launch then
prepares storage and rebuilds policy/environment with the final path:

| Selection | Behavior |
| --- | --- |
| `auto` | Existing `.lilbox/` selects `.lilbox/tmp`; otherwise private. |
| `private` on Linux | Namespace-owned tmpfs; lifetime follows sandbox processes. |
| `private` on macOS | Fresh mode-0700 `~/.cache/lilbox/private/run-*`; no supervisor. |
| `system` | Parent system temp; used by permissive. |
| Explicit path | Reusable user-owned directory with no group/other permission bits. |

macOS private directories persist after successful exec. Setup errors remove the
new directory through its temporary owner. Project/explicit directories intentionally
persist and may be shared. Existing permissions are validated, never repaired
silently. See [retention and limits](profiles.md#temporary-storage).

The single-threaded launcher enumerates `/dev/fd` before its `pre_exec` hook. The
hook performs only system calls: sets umask 077, sets both core-dump limits to zero,
and closes inherited descriptors above 2, except the explicitly owned
bubblewrap filter/mask descriptors. Those are marked inheritable for this exec and
consumed by bubblewrap before it executes the target. Keeping allocation and directory I/O
outside the hook avoids unsafe work in the process-launch callback.

Descriptors 0–2 are preserved. File descriptors opened by the
target after launch are governed by the sandbox. Except with the
[socket gate](#linux-socket-gate), successful process replacement
leaves no lilbox parent that must forward signals or translate exit codes.
Bubblewrap itself supervises the private PID namespace and target.
It uses `--new-session` to detach the host controlling terminal while preserving
standard-I/O descriptors. Host process groups are not visible in the private PID
namespace; inheriting that session caused interactive dash to fail during exit
cleanup. The new session preserves terminal I/O and shell exit codes, but host
terminal job control and controlling `/dev/tty` access are not promised. macOS
retains its original terminal session.
Configuration/launch errors are printed with a `lilbox:` prefix and exit 1;
subsequent sandbox-launcher/target failures retain their own status.

## Verification and distribution

Portable unit/CLI tests cover parsing, environment precedence, paths and aliases,
temporary-directory validation, argument forwarding, help, and
version output. The host suite covers actual read/write restrictions, symlinks,
ancestor renames, metadata precedence, TCP/Unix sockets, descendants, descriptors,
exit/signals, and terminal behavior.

The [native trust probe](../tests/fixtures/trust_roots.c) uses the Security and
CoreFoundation frameworks to compare public trust settings inside and outside
the default sandbox without contacting a server. The test reports counts/errors,
not private keys or passwords.

`just check` runs formatting, warning-free Clippy, and portable tests.
`just verify` additionally runs the ignored host suite for the current OS.
macOS needs a host permitting `sandbox-exec`; Linux needs bubblewrap, user
namespaces, seccomp, Python 3, and public CA certificates. Nested sandbox
initialization may be denied. Ordinary `cargo test` does not prove enforcement.

`Cargo.toml` supplies the version. `just package` uses
[scripts/release.sh](../scripts/release.sh) to build a locked release for the native
macOS/Linux target or an explicitly selected supported target (macOS ARM64/x86_64,
Linux ARM64/x86_64 GNU or musl). The target toolchain/linker must be installed;
bubblewrap is a runtime system dependency and is not bundled. It writes a
versioned tarball and SHA-256 sidecar in `dist/`. Archives include the executable,
README, license, changelog, `install.sh`, shipped profiles, the `examples/` gallery, and these docs. Python also writes the SHA-256 sidecar without a platform-specific checksum tool.
File order, ownership, modes, timestamps, and gzip headers are normalized; reproducibility assumes identical
compiled input bytes. Local packaging does not sign, notarize, tag, or publish releases.

`just bump [VERSION]` invokes [scripts/version.py](../scripts/version.py) to
prepare the package/lockfile version, README references, and changelog together.
It defaults to a patch increment and compares numeric stable versions against
the current version, local/remote tags, and GitHub releases, including drafts.
Unavailable remote history blocks preparation and publication. Commit and push
remain manual.

`just release [VERSION]` invokes `scripts/request-release.sh`, a wrapper around
the same helper. A newer optional version prepares edits and stops; the current
version dispatches the GitHub release workflow for a clean, pushed main commit.
The workflow shares source/version validation with the helper and repeats the
history checks immediately before creating a tag. A reusable verification workflow tests
and packages all four native OS/architecture combinations; Linux publication uses
static musl binaries. Ordinary push/PR CI calls that workflow without publication.
The manual release path adds optimized enforcement and publishes only after all
builds and archive checks pass. Its write-scoped final job creates the version tag
at the tested commit and publishes archives/checksums plus `install.sh`.

The POSIX installer detects OS/architecture, resolves latest or a pinned stable
version, verifies the archive checksum, and stages its executable, native profiles,
and guide. It validates the binary version before atomic replacement under the
requested prefix. Profile files come directly from the archive, using shared
HOME/XDG lookup. No executable command installs configuration.

Each existing shipped file gets an individual prompt through `/dev/tty`. Decline
or no terminal writes a versioned alternative; `--overwrite-profiles` explicitly
replaces regular files. Same-directory staging provides complete files, with
hard-link publication for new names and rename for approved replacements.
Profile-copy failures report a partial install and return nonzero. Progress messages
show the stages; completion prints a box logo, paths, PATH reminder, and coding-agent
prompt. The installer does not install sandbox backends. Offline regression tests
exercise native/legacy archive layouts, overwrite choices, symlinks, and failures.
See [development.md](development.md) for details.

`just release-installer` invokes `scripts/release-installer.sh` independently of
GitHub binary publication. It stages and syntax-checks the local installer, uses
gcloud to publish a single publicly readable object with a five-minute cache,
and verifies a GCS readback. The public URL is
`https://mo.town/lilbox/install.sh`; the backing object is
`gs://muthanna.com/lilbox/install.sh`. Binary and checksum downloads remain on
GitHub Releases. CI tests this uploader with a stubbed gcloud, without publishing.

CI runs portable checks, enforcement, packaging, and an online OSV lockfile gate
on Linux/macOS workflows. The same gate blocks release publication. Dependabot
configuration schedules Cargo and GitHub Actions updates. The complete contributor commands are in [AGENTS.md](../AGENTS.md).

The separate `www/` landing page is static HTML with embedded CSS/JavaScript and
one generated image. `just upload` runs `scripts/upload.sh`, which validates and
stages the page, publishes fingerprinted assets before the HTML to
`gs://muthanna.com/lilbox/`, and checks the HTML readback. Its public address is
`https://mo.town/lilbox/`. It retains previous assets and leaves the installer
object untouched. No site build or publication is part of binary releases.

## Extending the system

`Backend` exposes `render(&Policy)` and `command(&Policy)` returning fallible
results. Command construction returns `SandboxCommand`, owning a `Command` and
any descriptors needed by the launcher. Seatbelt needs no descriptors; Linux uses
anonymous memory files for its filter and each empty file mask. Add future OS implementations behind this interface and update
platform selection. They must enforce every requested policy feature or reject
the request. A backend must never silently ignore a restriction or launch without
confinement. Process hardening also needs an implementation appropriate to the OS.

Future network/proxy modes belong in the typed configuration and policy, with
backend validation and tests. A managed proxy would additionally require broker
startup, readiness, environment configuration, direct-connection restrictions,
and lifecycle management. The current process-replacement launcher does not
implement that lifecycle. Setting a proxy environment variable alone does not
enforce proxy use.

Keep this document and [profiles.md](profiles.md) synchronized with implementation
changes. Profile behavior comes from code as well as TOML; a renderer or environment
change can alter every installed profile without changing its file.
