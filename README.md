# audible-rs

[![Project status: WIP](https://www.repostatus.org/badges/latest/wip.svg)](https://www.repostatus.org/#wip)
[![Version](https://img.shields.io/github/v/release/mkb79/audible-rs?include_prereleases&label=version)](https://github.com/mkb79/audible-rs/releases)
[![CI](https://github.com/mkb79/audible-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/mkb79/audible-rs/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A command-line tool and Rust library for your own Audible account — a
ground-up reimplementation of [`mkb79/Audible`](https://github.com/mkb79/Audible)
and [`mkb79/audible-cli`](https://github.com/mkb79/audible-cli) as a single
Rust crate. It installs one binary, `audible`.

> [!WARNING]
> **Alpha — no stability guarantee.** Alpha releases are tagged (see
> [Releases](https://github.com/mkb79/audible-rs/releases)), but commands,
> flags, the config file and the on-disk database format may change at any
> time **without a migration path** (before the first stable release the
> database is recreated rather than migrated). Use it on a throwaway config
> first, and expect breakage.

## What it does

- **Accounts** — sign in with a short device code you confirm in any
  browser (no password typed here; alternatively the external-browser
  URL flow, a local browser-proxy with QR for headless boxes, or — as a
  deprecated fallback — the scripted login), import a legacy
  `audible`/`audible-cli` auth file, manage the auth-file password and
  its source, deregister.
- **Library** — sync your library into a local SQLite database (full and
  delta), list, full-text search, export (JSON/CSV), review the change
  log, browse series, podcasts and episodes.
- **Download** — owned titles as `aaxc` with resume, plus chapters,
  cover and PDF; optional lossless decrypt to a playable `m4b`.
- **FairPlay** *(experimental, macOS only)* — download, stream and play
  titles Audible serves with FairPlay, through Apple's AVFoundation.
- **Collections** — wishlist and archive (list, add, remove).
- **Raw API** — send authenticated requests to the Audible API for
  anything the higher-level commands don't cover.
- **Plugins & agent** — a capability-scoped plugin system and a resident
  session agent for backend/web-frontend use *(plugins run everywhere; the
  agent is Unix-only for now)*.

## Install

Linux, macOS (x86-64 and arm64) and Windows (x86-64) are supported. On
Windows the core commands and the plugin system work natively; only the
resident session agent stays Unix-only — if you need it on Windows, run
audible-rs under
[WSL2](https://learn.microsoft.com/windows/wsl/install) (see the
[step-by-step guide](https://github.com/mkb79/audible-rs/discussions/49)).

### Prebuilt binary (recommended)

Pick your platform below. The installer downloads the release binary, verifies
it against the published checksums, and puts `audible` on your `PATH`. By
default it installs the newest **stable** release; while the project is in alpha
(no stable release yet) it installs the newest pre-release, and once a stable
release exists you can pass `--pre` / `-Pre` to keep tracking pre-releases.

#### Linux / macOS

```sh
curl -fsSL https://raw.githubusercontent.com/mkb79/audible-rs/main/install.sh | sh
```

Installs into `~/.local/bin` (override with `--bin-dir <dir>`). Options:
`--pre`, `--version <tag>`, `--force`, `--completions`.

#### Windows

PowerShell:

```powershell
irm https://raw.githubusercontent.com/mkb79/audible-rs/main/install.ps1 | iex
```

Command Prompt (cmd) — run it through PowerShell:

```bat
powershell -c "irm https://raw.githubusercontent.com/mkb79/audible-rs/main/install.ps1 | iex"
```

Installs into `%LOCALAPPDATA%\Programs\audible-rs` (override with `-BinDir`) and
adds that folder to your user `PATH`. Options: `-Pre`, `-Version <tag>`,
`-Force`, `-NoModifyPath`, `-Completions`. No script? See
[Manual download](#manual-download).

---

audible-rs is the successor to `audible-cli` and shares the command name
`audible`. If you already have `audible-cli` installed, the installer asks
before replacing its command (pass `--force`/`-Force` to skip, or the bin-dir
override to install elsewhere); the config directories are separate, so
`audible-cli`'s data is left untouched. Replacing an older audible-rs is a
silent upgrade.

### Homebrew

On macOS, or on Linux with Homebrew:

```sh
brew install mkb79/tap/audible-rs
```

The formula installs the same prebuilt binary and verifies it against the
release checksums; `brew upgrade` follows new releases. While the project is
in alpha the tap tracks pre-releases; once a stable release exists it serves
stable releases only.

Pick **one** installation method. If you install with both Homebrew and
`install.sh`, you end up with two `audible` binaries and your `PATH` order —
not you — decides which one runs.

### Manual download

Grab the archive for your target from the
[Releases](https://github.com/mkb79/audible-rs/releases) page, verify it,
and place the binary on your `PATH`:

| Platform | Asset |
| --- | --- |
| Linux x86-64 | `audible-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux arm64 | `audible-<version>-aarch64-unknown-linux-musl.tar.gz` |
| macOS Intel | `audible-<version>-x86_64-apple-darwin.tar.gz` |
| macOS Apple Silicon | `audible-<version>-aarch64-apple-darwin.tar.gz` |
| Windows x86-64 | `audible-<version>-x86_64-pc-windows-msvc.zip` |

The Linux binaries are statically linked (musl) and run on any distribution.
On **Windows**, unzip the archive and run `audible.exe` (keep its folder on
`PATH`, or run it in place). Verify the download against `SHA256SUMS` from the
same release:

```sh
sha256sum -c SHA256SUMS --ignore-missing   # Linux
shasum -a 256 -c SHA256SUMS --ignore-missing  # macOS
```

```powershell
# Windows (PowerShell): the printed hash must match the .zip's line in SHA256SUMS
(Get-FileHash audible-<version>-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash.ToLower()
```

### From source

Requires a **Rust toolchain** and a **C compiler** (the bundled SQLite and
the TLS backend build from source):

```sh
cargo install --git https://github.com/mkb79/audible-rs
# or, from a clone:
cargo build --release   # binary at target/release/audible
```

### Optional tools for `download --decrypt`

`audible download --decrypt` needs one of these on `PATH` (or pointed at via
`AUDIBLE_FFMPEG` / `AUDIBLE_AAXCLEAN_CLI`):

- **ffmpeg** (≥ 4.4), or
- **[aaxclean-cli](https://github.com/Mbucari/aaxclean-cli) by Mbucari** —
  purpose-built and noticeably faster.

## Getting started

```sh
audible setup                 # 1. one-time interactive defaults
audible account login -m de   # 2. register an account (pick your marketplace)
audible library sync          # 3. pull your library into the local database
audible library list          # 4. browse, search and export it
audible download --missing    # 5. download owned titles (add --decrypt for m4b)
```

1. **`audible setup`** — run once after installing; it configures
   installation-wide defaults interactively.
2. **Add an account** — either register a fresh one with
   `audible account login` (pick the marketplace with `-m`, e.g. `-m de`,
   `-m us`, `-m uk`), or bring one over from the Python tools with
   `audible account import <file>`. `login` prints a short code: open
   `amazon.<tld>/code` in any browser (on any device), sign in with your
   Amazon account and enter it — your password never passes through the
   CLI. Pre-merger Audible accounts (DE/US/UK, `--audible-username`)
   sign in through a browser URL instead; see `audible account login
   --help` for the other methods.
3. **`audible library sync` first** — every library command reads from a
   **local database**, so you must sync at least once before `list`,
   `search`, `download --missing`, `series`, `library episodes` etc. return
   anything. Run it again whenever your library changes (new purchases,
   returns); it does an incremental delta sync when it can.
4. **Work with it** — `library list`/`search`/`export` read from the
   database, and **`audible download`** fetches owned titles (`--missing`
   for everything you don't have yet, or a specific ASIN); add `--decrypt`
   for a playable `m4b` (needs ffmpeg or aaxclean-cli — see [Optional
   tools](#optional-tools-for-download---decrypt)).

Most commands accept `-o table|json|plain` to choose the output format,
and global selectors `-a/--account`, `-m/--marketplace`,
`-s/--settings`. Run `audible --help` for the full command tree, or
`audible <command> --help` for any subcommand.

With `-o json`, every command prints exactly one envelope
`{"error", "warnings", "result"}`: the payload sits under `result`
(for `api`, the server's response verbatim — on an HTTP error together
with `error`), `warnings` lists machine-readable `{code, message}`
notes (e.g. titles a sweep skipped) and `error` is set when the run
fails — exit codes are unchanged. Commands whose stdout is a raw
artifact stay unwrapped: `completions`, `library export --csv`, the
`api` wire-debug flags (`--dry-run`, `--include`, `--output-file`),
`account cookies refresh --show-response`, and external plugins.

## Shell completions

Quickest — `audible completions --install` writes the script to the right
directory for your shell (bash, zsh or fish; detected from `$SHELL`), then
open a new shell:

```sh
audible completions --install          # current shell
audible completions bash --install     # or name a shell
```

(zsh: the target dir must be on your `$fpath`.) To place it yourself
instead, print the script and redirect it where your shell looks:

```sh
audible completions bash > ~/.local/share/bash-completion/completions/audible
audible completions zsh  > ~/.local/share/zsh/site-functions/_audible
audible completions fish > ~/.config/fish/completions/audible.fish
```

`audible completions <shell>` also covers `powershell` and `elvish`. Or let the
installer set it up in one step: `install.sh --completions` runs `--install` for
the shells it finds.

**Windows (PowerShell).** PowerShell has no auto-loaded completions directory,
so `--install` does not apply there — completion is registered from your profile
instead. The installer sets it up for you: run it with `-Completions` (or
`$env:AUDIBLE_COMPLETIONS=1` for the piped one-liner). That adds a line to your
`$PROFILE` which loads completion from the current `audible` on every new shell,
so upgrades need nothing further. To turn it on after the fact, re-run the
installer with `-Completions`, or add that line to your profile yourself:

```powershell
audible completions powershell | Out-String | Invoke-Expression
```

## Commands

Commands are grouped by noun; each has subcommands (`audible <noun>
--help`):

| Command | What it covers |
| --- | --- |
| `setup` | One-time interactive defaults. |
| `account` | Sign in / import / logout, marketplaces, password, cookies, token, activation bytes, Widevine CDM, export. |
| `settings` | Reusable settings bundles (download options, filename scheme, …). |
| `config` | Get/set/unset raw configuration values. |
| `library` | `sync`, `list` (with `--kind book,podcast,episode`), `search`, `episodes`, `export`, `changes`, `add`, `remove`. |
| `series` | Series volumes, including the ones you are missing. |
| `download` | Download owned titles (audio/chapter/cover/pdf), decrypt, reorganize, orphans, info. |
| `fairplay` | *Experimental, macOS only:* FairPlay `download`, `stream` and `play` (see below). |
| `collections` | Wishlist and archive (`list`, `add`, `remove`). |
| `annotations` | Bookmarks, notes, clips and last-position. |
| `api` | Send raw authenticated requests to the Audible API. |
| `db` | Maintain the local database (backup/restore, vacuum, integrity, downloads bookkeeping). |
| `plugin` / `agent` | Plugin discovery and the resident session agent *(the agent is Unix only)*. |

## Where things live

`audible` follows platform conventions (and honours `XDG_*` on Linux).
Set `AUDIBLE_CONFIG_DIR` to override the config location (useful for
throwaway setups). Set `AUDIBLE_PYTHON` to pin the interpreter used for
Tier-B (`cmd_*.py`) plugins when the auto-pick is awkward — e.g. past a
pyenv-win `python3.bat` shim on Windows.

| | Linux / macOS | Windows |
| --- | --- | --- |
| Config + auth files (`config.toml`, `*.auth`) | `~/.config/audible` | `%APPDATA%\audible` |
| Data — library database, downloads | `~/.local/share/audible` | `%LOCALAPPDATA%\audible` |

The library database lives under the data directory in `db/`. There is
one SQLite file **per Audible identity (`user_id`)**, not per config
account or per marketplace — so two accounts that resolve to the same
`user_id`, or the same account across several marketplaces, all share
one database (marketplace is a column, not a separate file). Downloads
default to `downloads/` under the data directory unless you set a
`download_dir`.

## FairPlay (experimental, macOS only)

`audible fairplay` downloads, streams and plays titles that Audible
serves with FairPlay, the DRM of its Apple apps. It uses Apple's
AVFoundation through Rust bindings and exists on macOS only. It works
with accounts registered as an iPhone and as an Android device alike —
FairPlay runs on the Mac, not on the registered device.

```sh
audible fairplay download --asin B0EXAMPLE1     # --codec xhe, --spatial, --quality normal
audible fairplay play --asin B0EXAMPLE1         # offline, --start or --exact-start, --duration
audible fairplay stream --asin B0EXAMPLE1       # online, nothing is stored
```

Unlike `audible download`, a FairPlay download is **not a file you can
keep or convert**: it is an AVFoundation package (`.movpkg`) that only
plays through AVFoundation with its stored key — no `m4b`, no export. The
keys are bound to this Mac. AVFoundation downloads into the system cache
(`~/Library/Caches/com.apple.nsurlsessiond/Downloads/`); the finished
package then moves into the FairPlay store, so no cache cleanup can take
it. (Apple's documentation expects a package to stay where it was
downloaded; a moved one plays fine.)

`audible fairplay` keeps apart from the rest of the CLI: it writes
nothing to the library database. Its own store —
`~/Library/Application Support/audible-rs/FairPlay/`, or `--dir` outside
the download dir — holds the packages, an `index.json` and the
persistable keys (owner-only). Covers, chapters and PDFs still come
from `audible download`.

## The auth-file password

The auth file is encrypted by default, so every command that talks to
Audible needs its passphrase. It can be entered interactively (the
default), read from `AUDIBLE_AUTH_PASSWORD[_<NAME>]`, taken from the
stdout of a nominated command, or read from a `0600` passwords file:

```bash
audible account password source <prompt|env|command|file>
```

`command` mode is what connects audible-rs to a secret store.
[docs/password-sources.md](docs/password-sources.md) covers all four
sources and has ready-made recipes for the macOS Keychain, `secret-tool`,
`pass`, PowerShell SecretManagement, DPAPI and the 1Password CLI.

## Security

- Auth material is stored in an encrypted envelope (Argon2id +
  XChaCha20-Poly1305) by default; an unencrypted mode exists but is not
  recommended. See [The auth-file password](#the-auth-file-password) for
  how the passphrase is supplied.
- Credentials never appear in logs, errors or command output at any
  verbosity level.
- The tool only ever touches **your own** account and the content you
  own.

## Documentation

This README is a starting overview, and `--help` on any command is the
authoritative reference. Longer-form guides live under `docs/`:

- [The auth-file password](docs/password-sources.md) — the four password
  sources, and recipes for OS keychains and password managers.

Changes between releases are tracked in [CHANGELOG.md](CHANGELOG.md)
(Keep a Changelog format). The file — like the GitHub release notes — is
generated from the commit history with [git-cliff](https://git-cliff.org),
so both always match; don't edit it by hand.

## License

MIT — see [LICENSE](LICENSE).

## Disclaimer

This project is **not affiliated with, endorsed by, or connected to
Audible or Amazon**. "Audible" is a trademark of its respective owner.
It is an independent tool for accessing **your own** Audible account and
**your own** purchased content; use it in accordance with Audible's terms
of service and the laws that apply to you.
