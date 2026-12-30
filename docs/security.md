# Security and authentication

lilbox restricts commands with macOS Seatbelt or Linux bubblewrap. The default
profile is closed: it grants the workspace, coding tools, selected caches, and
agent state while allowing network access. Permissive host access requires
`-p permissive`.

- [Credential protection](#credential-protection)
- [Agent authentication](#agent-authentication)
- [Networking and certificates](#networking-and-certificates)
- [Security boundaries](#security-boundaries)
- [Startup failures](#startup-failures)

## Credential protection

| Layer | Default behavior | Limit |
| --- | --- | --- |
| Credential files | Denies common SSH/cloud credentials, password stores, browser data, history, `~/Private`, and launch-directory `.env` files. | Fixed paths; no recursive secret scan. |
| Configuration | Denies the lilbox config directory and all inherited profile files, including symlink targets. | Independent of credential protection; Linux omits paths absent at startup. |
| Environment | Removes common API keys, tokens, passwords, cloud credentials, SSH/GPG agent pointers, and database URLs. | Name-based matching cannot identify every secret. |
| Injection hooks | Removes loader, interpreter, and shell injection variables. | `keep` cannot restore them; `set` rejects them. |
| Process setup | Closes extra inherited descriptors, sets umask 077, and disables core dumps. | Standard input/output/error remain inherited. |

The exact inventories are in the profile reference:

- [Denied filesystem paths](profiles.md#shared-filesystem-restrictions)
- [Sensitive and injection variables](profiles.md#environment-rules)
- [Linux mount restrictions](profiles.md#linux-bubblewrap-permissions), including
  startup omission of missing deny paths

Use `lilbox check --secrets` for an optional filename-only project inventory. It
reports candidates and skipped regions, never contents, and does not change policy.

Use `filesystem.deny` and `environment.drop` for private paths or variables outside
the built-in lists. Removing a variable does not block access to its underlying
file or service.

## Agent authentication

### Pass a required API key

Keep the variable in an agent-specific profile rather than storing its value in
TOML:

```toml
version = 1
extends = "default"

[environment]
keep = ["ANTHROPIC_API_KEY"]
```

`keep` passes an existing parent variable; it does not create one. Explicit `drop`
rules still win. See [environment precedence](profiles.md#environment-rules).

### Use saved login state

- Agent state such as `~/.codex` and `~/.claude` is not on the built-in deny list.
  The default explicitly grants it; permissive also exposes it unless denied.
- Closed profiles need explicit grants for agent state and runtime files.
- Keychain-based logins may fail in offline profiles or when direct keychain-file
  access is required.

### Reopen a denied path

An ordinary allow never beats a deny. Name the exception in `[filesystem.override]`:

```toml
[filesystem.override]
allow_read = ["~/.ssh/known_hosts"]
```

- Name the narrowest path. Everything else in the denied directory stays denied.
- A later profile can always deny it again, without a keyword.
- lilbox's configuration directory and profile files can never be overridden.
- An override that cannot work is an error, not a silent no-op.
- Prefer this to `filesystem.protect_credentials = false`, which drops the whole
  built-in list.

See [rule precedence](profiles.md#rule-precedence) for the exact rule.

### Docker and other local sockets

Denies also cover Unix sockets below the path. The built-in list blocks Docker engine
sockets on both platforms, including in `permissive`.

- **Reopening a Docker socket usually gives access to all your files.** A container
  can mount any host path, including paths that lilbox denies.
- An agent socket, such as an SSH agent's, lets a program use your keys without
  reading them.

See [Unix sockets and Docker](profiles.md#unix-sockets-and-docker).

#### Selected sockets on Linux

With `service_ipc=false`, lilbox opens the sockets in `override.allow_sockets` itself.
A small part of lilbox then keeps running **outside** the sandbox and answers requests
from programs inside:

- It accepts only a socket path, and checks its real location against the profile.
- Programs inside never hold a Unix socket that they could connect themselves.
- A bug in this part could expose other sockets. Profiles without `allow_sockets` do
  not run it.

### Run the pi coding agent

The shipped `pi` profile keeps pi's own code, extensions, and settings read-only.
On macOS, [the remaining symlink gaps](#symlinks-in-granted-directories) can still
defeat this at the next launch.
Commands that pi runs can still read its provider keys. On macOS they can also read
its saved logins. See [the pi profile](profiles.md#the-pi-profile).

## Networking and certificates

### Network policy

| Policy | macOS | Linux |
| --- | --- | --- |
| `network = "allow"` | Allows network operations and native trust services, subject to runtime restrictions below. | Shares host networking; `runtime.service_ipc=false` additionally blocks Unix/VM service sockets. |
| `network = "deny"` | Blocks Seatbelt network operations, including TCP/UDP and Unix connections. | Uses a private network namespace and blocks socket creation, including Unix sockets and socketpairs. |

Linux offline mode permits route-netlink inside the private namespace for
bubblewrap's loopback setup. See [Linux networking](profiles.md#linux-networking-and-certificates).

Online profiles allow DNS, inbound/outbound TCP/UDP, HTTPS, and WebSockets. There
is no domain or port allowlist, forced proxy, or managed proxy. Setting
`HTTPS_PROXY` does not prevent a program from connecting directly.

### Proxy and CA settings

When environment inheritance is enabled, these settings remain available unless
explicitly dropped:

| Purpose | Variables |
| --- | --- |
| Proxies | `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `FTP_PROXY`, `NO_PROXY`, and lowercase equivalents |
| Certificate locations | `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `AWS_CA_BUNDLE` |

- Inherited proxy URLs containing userinfo are dropped unless
  `environment.keep_proxy_credentials=true`, including when matched by `keep`.
- The default explicitly keeps these names; isolated does not.
- A CA environment variable grants no filesystem access. Closed profiles need
  read access to custom bundles and runtime files.
- TLS certificate verification is never disabled.

### macOS trust services and keychains

| Situation | Behavior |
| --- | --- |
| Online profile with `runtime.keychain=true` | Native certificate/trust services remain accessible. Blocking SecurityServer/securityd also blocks public root discovery and can cause `UnknownIssuer` errors. |
| Offline profile with credential protection | Common credential-service Mach lookups are denied. |
| Private keychain files | Direct access remains denied while credential protection is enabled. |

File denial does **not** block all service-mediated keychain access. Online
programs may access keychain APIs subject to macOS authorization. The default
disables common service IPC separately from networking. Linux blocks
new Unix/VM service sockets, except [selected ones](#selected-sockets-on-linux); macOS blocks named Unix endpoints and restricts Mach
lookups. The macOS DNS resolver socket stays reachable while online.
Set `runtime.service_ipc=true` only when needed: on macOS it exposes every local
socket that is not below a denied path, not only those in granted directories.

`runtime.keychain=false` additionally blocks macOS security services and may break
native TLS discovery. Linux rejects that setting as unsupported.

`runtime.clipboard=true` lets programs read everything you copy, including passwords
from a password manager, and replace it. It is on in `permissive`, and in `pi` on macOS.
See [clipboard](profiles.md#clipboard).

## Security boundaries

Open mode protects selected paths; it is not workspace confinement. Closed mode
reduces access to explicit grants. Neither mode is a VM or separate user account,
and lilbox is not an independently audited security boundary.

| Outside the protection boundary | Consequence |
| --- | --- |
| Linux deny paths absent at startup | Ignored for that run; later creation/access may be allowed by the remaining policy. |
| Secrets at unlisted paths, copies, and pre-existing hard links | They may remain readable under an allowed path. |
| Allowed services and process/IPC operations | File restrictions do not prevent every indirect route to data. |
| Inherited stdin/stdout/stderr | They can expose data or an existing network capability. |
| System shell startup files or explicit startup overrides | A shell can reload data from accessible files. |
| A hostile parent environment | lilbox starts before it can scrub the child's environment. |
| Symlinks at granted paths | An ordinary `allow_write` follows symlinks at launch. See [below](#symlinks-in-granted-directories). |
| Cooperating unsandboxed filesystem changes | Source identity checks detect ordinary replacements; general path resolution still has TOCTOU limits. |
| Unreviewed `.lilbox/profile.toml` | It is trusted policy and can widen permissions; review unfamiliar repository policies first. |
| CPU, memory, task count, and disk exhaustion | No resource quotas beyond disabling core dumps. |
| Project/system/explicit temporary directories | Persistent or shared by choice; use private storage for per-run separation. |

### Symlinks in granted directories

Grants are resolved once, at launch, and ordinary grants follow symlinks:

1. A profile grants writing to `~/cache`.
2. A sandboxed program replaces `~/cache` with a link to `~/Documents`.
3. The **next** launch follows the link and grants writing to `~/Documents`.

lilbox prevents step 2 for directories that exist at launch. Their ancestors cannot be
renamed either. These gaps remain:

| Platform | What a program can still replace with a link |
| --- | --- |
| macOS | A granted **file**, or a granted path that was **absent** at launch. Ordinary ways to create a link there are refused, but the system call `renameatx_np(RENAME_SWAP)` is not. |
| Linux | A granted path that was absent at launch, if its parent is writable. |
| Both | A link that the written path of a grant passes through, if its directory is writable. On macOS, this applies only to links further along a chain of links. |

- Create granted directories before the first launch, and write their real paths.
- Prefer granting existing directories to granting single files.
- A gap gives the current run nothing. Only later launches are affected.
- Denied paths stay denied, because denies apply to the link's target.
- An override that a link redirects has no effect.
- Deny the paths that matter most, instead of only not granting them.
- After running untrusted code, check the resolved paths with
  `lilbox profile show --all`.

### Symlinks to protected paths on Linux

A mount cannot cover a symlink. If `~/.ssh` links to `~/dotfiles/ssh`:

- The target is protected in the current run, under both names.
- A program that may write in your home, as in `permissive`, can delete the link. Later
  launches then no longer protect `~/dotfiles/ssh`.
- The same applies to a linked `~/.config/lilbox`. A program could then supply its own
  configuration for the next launch.

lilbox warns at launch and in `check`. Use real directories, or also list the targets in
`filesystem.deny`. Never use a linked configuration directory with such a profile.
macOS protects the links themselves.

Review narrow grants with `lilbox check` and `policy`. See the
[profile reference](profiles.md) for effective permissions and the
[design](design.md) for enforcement details.

## Profile and temporary-storage integrity

Profile sources and their ancestors must be user/root-owned and not group/other
writable. Files are read through retained descriptors and revalidated before exec.
`--allow-shared-profiles` is an explicit ownership/mode relaxation, not a repair.
See [profile integrity](profiles.md#profile-integrity).

Existing local policy files are denied even when `-p` selects another profile.
Linux's absent-deny limitation applies to a missing `.lilbox/profile.toml`; create
and review local policy outside the sandbox before running untrusted project code.

Private Linux scratch uses per-invocation tmpfs. macOS uses separate mode-0700
per-run directories with documented retention. Project scratch is deliberately
persistent at `.lilbox/tmp`; permissive uses system temp. See
[temporary storage](profiles.md#temporary-storage).

## Startup failures

Run `lilbox doctor [PROGRAM]` for a real backend startup probe, selected-profile
trust checks, and executable discovery with remedies. The requested program is
never executed. See [doctor checks](profiles.md#diagnose-the-host).

| Failure | What to check |
| --- | --- |
| macOS `sandbox_apply: Operation not permitted` | Nested Seatbelt initialization may be blocked. Try an ordinary terminal. |
| Linux namespace or seccomp failure | Check host/container restrictions and AppArmor policy; bubblewrap requires user namespaces and seccomp. Ubuntu's unprivileged-user-namespace restrictions can produce `setting up uid map: Permission denied` or `loopback: Failed RTM_NEWADDR`. The host administrator must permit bubblewrap's namespaces. |
| An agent's inner sandbox fails | Review the agent's sandbox settings; lilbox does not change them automatically. |
| Missing launcher, invalid policy, or unsupported platform | Install the required backend or correct the profile. |

lilbox preserves launcher diagnostics and never retries a failed launch without
confinement. Seatbelt's deprecated/private command-line interface can change
between macOS releases.

## Platform references

- [Apple App Sandbox model](https://developer.apple.com/documentation/security/app-sandbox)
  and `man sandbox-exec`
- [Codex Seatbelt implementation](https://github.com/openai/codex/tree/main/codex-rs/sandboxing/src),
  used as an implementation reference
- [Bubblewrap](https://github.com/containers/bubblewrap)
