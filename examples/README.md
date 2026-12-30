# Example profiles

These are editable starting points. The installer copies only the shipped `default`,
`permissive`, `isolated`, and `pi` profiles plus AGENTS.md; it does not install this gallery.

| Profile | Parent | Effective behavior |
| --- | --- | --- |
| [work.toml](work.toml) | `default` | Closed coding filesystem/online network with extra private-path denies, company-variable drops, and editor/pager settings. |
| [codex.toml](codex.toml) | `work` | Adds a customer-data deny and explicitly keeps `OPENAI_API_KEY`. Demonstrates a four-profile chain including isolated. |
| [docker.toml](docker.toml) | `default` | Reopens the denied Docker socket with `filesystem.override`. **Docker access usually means host file access.** Written for macOS; its comments give the Linux settings. |
| [work-offline.toml](work-offline.toml) | `work` | Keeps the closed coding filesystem grants, denies networking, drops proxy variables, and overrides just the pager setting. |
| [workspace-offline.toml](workspace-offline.toml) | None | Closed baseline: system reads, CWD read/write, basic runtime, and scratch storage; no networking or general environment inheritance. |
| [workspace-online.toml](workspace-online.toml) | `workspace-offline` | Retains closed filesystem grants and denies; allows networking/native trust services and explicitly keeps proxy/CA variables. |

The `work` family assumes the shipped default's settings. A local `default.toml`
in the selected configuration directory takes precedence over the embedded
fallback and can change its behavior. The workspace profiles are independent of
`default` and `isolated`.

All examples keep built-in credential protection. Denies, including CWD
`.env`/`.env.local` and all configuration dependencies, beat ordinary grants. Only
`docker` makes an exception, with an [override](../docs/profiles.md#rule-precedence).
Online profiles retain native macOS certificate service access; direct private
keychain file access is still denied. Offline profiles also restrict the common
credential service Mach lookups. Scratch uses `.lilbox/tmp` when `.lilbox/` exists, otherwise per-run private
storage. See [temporary storage](../docs/profiles.md#temporary-storage).

The all-profile strict check includes permissive and warns about its broad
filesystem/network/environment combination. `work-offline` also warns about its
intentional proxy drops overriding inherited keeps. Review these expected
warnings, or select `-p work` to check only a closed example and its parents.

## Try without installing profiles

From the lilbox source directory, after `just build`:

```sh
./target/debug/lilbox --config-dir ./examples check --strict
./target/debug/lilbox --config-dir ./examples -p work shell
./target/debug/lilbox --config-dir ./examples -p codex codex
./target/debug/lilbox --config-dir ./examples -p workspace-offline exec /bin/ls
```

With an installed binary (or from an extracted release), use `lilbox` (or
`./lilbox`) in place of `./target/debug/lilbox`. From another project directory,
pass the absolute path to this `examples/` directory. `${CWD}` and relative paths
always refer to the invocation directory, including entries inherited from a
parent. Using the whole directory also keeps parent dependencies available.

Closed profiles are suitable for system-command demonstrations. Before using
one for an agent or build tool, add the specific executable/runtime reads, cache
and state writes, and authentication settings it needs. Keeping a custom CA
variable alone does not grant access to its certificate file. Network allow is
unrestricted; proxy variables do not enforce proxy-only access.

## Install selected examples

Copy a chosen profile **and its non-default parents** to your config directory.
For example, from this directory's parent:

```sh
config_dir="${XDG_CONFIG_HOME:-$HOME/.config}/lilbox"
mkdir -p "$config_dir"
cp -i examples/work.toml examples/codex.toml "$config_dir/"
lilbox -p codex check
lilbox -p codex codex
```

`cp -i` asks before overwriting an existing file. For `workspace-online`, copy both
`workspace-offline.toml` and `workspace-online.toml`. For `work-offline`, also copy
`work.toml`. No `default.toml` copy is required: the built-in fallback is available.

Child scalars override; lists append and deduplicate; `environment.set` merges by
exact key. Empty lists do not erase inherited entries. Deny/drop rules win, except
over a qualifying `filesystem.override`.
Use [the configuration guide](../README.md#profiles) and
[the complete permissions reference](../docs/profiles.md) when adapting these
examples. Run `lilbox check` from the intended working directory after editing.

On Linux these profiles use bubblewrap. Denied paths absent at startup are ignored
for that run; their parent directories stay writable and no placeholders are made.
Check reports these omissions as warnings, so strict mode may fail on a fresh
filesystem. Review the ignored paths and understand that later creation/access can
be allowed. See [Linux permissions](../docs/profiles.md#linux-bubblewrap-permissions).
The workspace profiles include system library/configuration grants for both OSes.
The `docker` example is refused on Linux until you apply the settings in its comments.
