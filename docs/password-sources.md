# The auth-file password

The auth file is encrypted by default, so every command that talks to
Audible needs its passphrase. Each `audible` run is a separate process,
which by default means entering the passphrase every time. Four sources
are available:

| Source | Where the passphrase comes from |
| --- | --- |
| `prompt` | Requested interactively. The default; nothing is stored. |
| `env` | `AUDIBLE_AUTH_PASSWORD_<NAME>`, falling back to `AUDIBLE_AUTH_PASSWORD`. |
| `command` | The stdout of a nominated command. |
| `file` | A `0600` `authorized_keys`-style file (`passwords` in the config dir), keyed by account. The passphrase is stored in plaintext. |

Each source is configured per account — `password_source`,
`password_command` and `password_file` all live under
`[accounts.<name>]` — but the command takes no account argument. It acts
on the **selected** account, which is resolved from the global
`-a/--account` flag, then `AUDIBLE_ACCOUNT`, then `default_account`, then
the sole account if only one is configured:

```bash
audible account password source <prompt|env|command|file>   # selected account
audible account password source <prompt|env|command|file> -a <account>
```

Without a terminal — cron, a systemd unit — a `prompt` account cannot be
asked for its passphrase, and the run fails with `account "<name>" is
locked`. `env`, `command` and `file` are the sources for that case.

## Environment variables

`AUDIBLE_AUTH_PASSWORD_<NAME>` is checked first, then
`AUDIBLE_AUTH_PASSWORD` as a fallback, so several accounts can each carry
their own passphrase with one shared default. `<NAME>` is the account name
uppercased with `-` replaced by `_` — account `book-club` reads
`AUDIBLE_AUTH_PASSWORD_BOOK_CLUB`.

These variables are only consulted when the source is `env`. Exporting one
while an account is still on the default `prompt` source has no effect on
`library`, `download` and the other data commands, and prompting
continues. The `account` maintenance commands are the exception: they also
accept the variables as a non-interactive fallback on a `prompt` account.

## Using an OS keychain or password manager

`command` mode is the general-purpose hook: any command that prints a
secret to stdout is accepted, which covers the mainstream secret stores
without audible-rs integrating with them individually. The command runs
through the shell: `sh -c` on Linux and macOS, `cmd /C` on Windows. Each
recipe below stores the passphrase once, then points the account at it.

`audible account password source command` verifies that the command
opens the auth file before saving anything, so an incorrect command fails
immediately rather than locking the account.

Without a terminal — cron, a systemd unit — the command has 60 seconds to
print the passphrase; after that the run fails instead of waiting forever.
At a terminal there is no limit, so the command can ask you for something,
and Ctrl-C ends one that hangs.

Throughout the recipes, `<account>` is the audible-rs account name; it
selects the account via `-a`. The Keychain and `secret-tool` recipes also
use it as the key of the entry, so several accounts keep separate
entries. The other recipes use one entry called `audible-rs`; with
several accounts, give each its own entry name.

### macOS — Keychain

`security` is built in. Passing `-w` as the final option prompts for the
passphrase, keeping it out of shell history:

```bash
security add-generic-password -s audible-rs -a <account> -U -w
audible account password source command -a <account> \
  --command 'security find-generic-password -w -s audible-rs -a <account>'
```

### Linux — GNOME Keyring or KWallet

Both speak the Secret Service API, so `secret-tool` addresses either.
The package is `libsecret-tools` on Debian/Ubuntu and `libsecret` on Arch
and Fedora:

```bash
secret-tool store --label='audible-rs' service audible-rs account <account>
audible account password source command -a <account> \
  --command 'secret-tool lookup service audible-rs account <account>'
```

`secret-tool` requires a D-Bus session and an unlocked keyring, so it may
fail or block over SSH and in containers.

### Linux — pass

The standard Unix password store is GPG-backed and works over SSH via
`gpg-agent`:

```bash
pass insert audible-rs
audible account password source command -a <account> \
  --command 'pass show audible-rs | head -n1'
```

### Windows — DPAPI

On Windows the command runs through `cmd /C`, which sets two rules for
whatever goes into `--command`: write a pipe as `^|`, and use no double
quotes — they do not reach the called program intact.

Windows has no built-in command that reads a password back from
Credential Manager (`cmdkey` stores, but cannot retrieve), so this recipe
uses DPAPI, which needs no additional modules. `ConvertFrom-SecureString`
encrypts to the current Windows user, so only that user can read the file
back. Reading it back as plain text needs PowerShell 7 or later (`pwsh`).
Run both commands in PowerShell:

```powershell
Read-Host -AsSecureString | ConvertFrom-SecureString | Set-Content "$env:APPDATA\audible\pass.dpapi"
audible account password source command -a <account> `
  --command 'pwsh -NoProfile -Command Get-Content $env:APPDATA\audible\pass.dpapi ^| ConvertTo-SecureString ^| ConvertFrom-SecureString -AsPlainText'
```

The single quotes keep `$env:APPDATA` as it is; `pwsh` resolves it on
each run.

This recipe follows the documentation of the commands it uses; it has
not been run on a Windows machine yet. If it needs a correction, please
open an issue.

### Any platform — 1Password CLI

[`op`](https://developer.1password.com/docs/cli/) supports desktop-app
integration for Touch ID and Windows Hello unlock. The following assumes
the password is stored in an item called `audible-rs` in the built-in
vault. Individual and family accounts call that vault `Personal`;
business accounts use another name for it:

```bash
audible account password source command -a <account> \
  --command 'op read op://Personal/audible-rs/password'
```

Bitwarden follows the same pattern (`bw get password audible-rs`, which
needs `BW_SESSION`).
