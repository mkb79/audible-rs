# Widevine external licensing helper — contract v1

Authoritative wire contract between audible-rs (the **bridge**) and the account's
configured Widevine licensing **helper**. Layered on the generic helper transport
(envelope version 1). This document defines the Widevine message vocabulary and
which reply finishes the workflow. It does not describe any helper's internals.

*(v1: finalizes the earlier review draft. The complete-PSSH-box requirement, the
whole-array key validation, and the Widevine error codes are now normative;
byte-identical duplicate key entries are treated as one entry; spatial selection
stays separate from the helper, which makes no L1 claim.)*

## 1. Layering and versioning

Two independent versions apply:

- **Transport / envelope version = 1** — the JSON-Lines framing owned by the
  generic transport: one UTF-8 JSON object per line, `\n`-terminated, `version`
  on every line, `message` type, object `data`, optional opaque `state`, the
  `error` reply shape, 1 MiB line cap, a 30 s per-exchange and shutdown deadline,
  EOF-on-stdin shutdown. Shared by **all** DRM helpers. A helper must speak it.
- **Widevine contract version = 1** — this document: the Widevine message types
  and terminal/continuation rules. **Independent** of the transport version and
  of other DRM contracts (e.g. FairPlay). Reported in every `check_ok`. This rev
  defines `contract == 1`; the bridge accepts exactly that value.

A helper must satisfy **both**: the envelope validates itself on every line; the
Widevine contract is validated via `check` — both at `account widevine set
--helper` and at the start of **every** helper session, before the first
`widevine_start`.

`state` is unused in Widevine v1: the helper holds all per-session context
(provider credentials, service certificate, provider session id) in its own
process memory between messages and never round-trips `state`.

## 2. Session model and ownership

One helper process per licensing session, started through the account's
configured command with **no** mode argument. One exchange outstanding at a time;
the helper sends exactly one reply per request on stdout and flushes it. The
**bridge** decides which reply is terminal. `error` ends the session. EOF on
stdin tells the helper to exit cleanly (status 0, no further stdout). Every
session opens with `check`. Time between exchanges is unbounded.

Responsibility split:

- **audible-rs (bridge):** ASIN→title; selecting the audio track and its KID;
  parsing the manifest and presenting the **complete** PSSH box; the
  authenticated Audible `drmlicense` request; the local `.wvkey` sidecar cache
  (evaluated **before** any helper process starts); all result verification
  (array validation, KID match), sidecar writing, and user-facing diagnosis,
  including an Audible-side rejection of the license request.
- **helper:** its own provider credentials / key material and service
  certificate (in its own configuration); the Widevine license challenge; opening
  the license into the content keys; its own optional cache; structured errors.
  The helper never returns secrets other than the final content keys.

## 3. Handshake — `check` / `check_ok` (side-effect-free, no network)

| Direction | message | data |
|---|---|---|
| bridge → helper | `check` | `{ "api": "widevine" }` |
| helper → bridge | `check_ok` | `{ "api": "widevine", "contract": <u32>, "capabilities": [<string>...] }` |

Field rules:

- `check.data.api` is **required** and is `"widevine"` for this path (it lets a
  multi-DRM executable know which API is probed).
- `check_ok.api` is **required** and MUST equal the requested `api`.
- `check_ok.contract` is **required**: the Widevine contract version the helper
  will speak for the rest of this session. This rev accepts **`1` only**.
- `check_ok.capabilities` is a **required** JSON array of strings (empty `[]` is
  valid). Advertising `"cache"` **permits** a `cached_keys` reply this session (it
  does not promise one; a cache miss still produces `license_request`). Unknown
  capability strings are ignored.
  - `capabilities` lists **only optional** features that change the protocol
    flow — today just `"cache"`. The mandatory operations (producing a license
    challenge and opening the license) are **not** capabilities: they are
    guaranteed by `api:"widevine"` + `contract:1` and MUST never be listed here.

The check is local and needs neither a title nor a network call. After `check_ok`
the helper waits for either EOF (at `account widevine set --helper`) or
`widevine_start` (at a download) on the **same** process.

**Always run, never persisted:** `check` is the first message of **every** helper
session — the one-shot session at `account widevine set --helper` (start →
`check` → `finish`) and every download session (start → `check` →
`widevine_start` → …). Only the configured command is stored (it is the account
config); the `check` result (`api`/`contract`/`capabilities`) is **not** persisted
and is re-validated each session from that session's own `check_ok`. An
**incompatible** helper is therefore rejected on its next invocation, and the
process that reports the capabilities is the one that then serves the download, so
the gate cannot drift mid-session.

## 4. Title exchange

| Direction | message | data | kind |
|---|---|---|---|
| bridge → helper | `widevine_start` | `{ "asin", "pssh_b64" }` | — |
| helper → bridge | `cached_keys` | `{ "keys" }` | **terminal** |
| helper → bridge | `license_request` | `{ "challenge_b64" }` | **continuation** |
| bridge → helper | `license_response` | `{ "license_b64" }` | — |
| helper → bridge | `keys` | `{ "keys" }` | **terminal** |

- `asin`: the title identifier (string).
- `pssh_b64`: the **complete Widevine PSSH box** from the manifest, including its
  box header (base64). The bridge presents the whole box; the helper owns the
  challenge and needs the full box, not the inner initialization data.
- Success reply to `widevine_start` is **exactly one of**:
  - `cached_keys` — the helper already holds this title's keys (its own cache).
    The bridge **skips** the Audible request, validates and matches the keys
    (§5), and `finish()`es. Accepted only when **this session's** `check_ok`
    advertised `"cache"`; an unadvertised `cached_keys` is an unexpected type and
    is rejected (§6). Because `widevine_start` does not carry the selected
    track's KID, the helper decides hit versus miss from the supplied PSSH
    alone: with no cached result for that PSSH it MUST reply `license_request`.
    It cannot tell whether a cached result covers the track the bridge will
    select; a `cached_keys` reply whose keys do not include that KID is
    therefore a **cache mismatch** the bridge detects and reports (§5), with no
    automatic fresh-license attempt — not a helper fault.
  - `license_request` — `challenge_b64` is the Widevine license challenge
    (base64). The bridge performs the Audible `drmlicense` request and sends
    `license_response`.
- `license_response.license_b64`: the Audible `drmlicense` reply's binary license
  payload (base64). The **same** helper process opens it and replies `keys`.
- Both terminal replies use the same array shape:
  `{ "keys": [ { "kid_b64": "<KID>", "key_b64": "<content key>" }, ... ] }`.

**Complete-box requirement.** When a Widevine helper is the configured key source
and the manifest supplies only raw initialization data (no PSSH box), the bridge
reports that this helper requires a complete Widevine PSSH box and stops **before**
sending `widevine_start`. The bridge neither labels raw data as a box nor
synthesizes a replacement box. (The native `.wvd` CDM path, which builds the
challenge itself, keeps its existing handling of raw init data.)

The bridge accepts only the reply types listed for the current step; an unexpected
success type is rejected before its `data` is deserialized, so a wrong type is
never trusted even if its fields fit.

## 5. Key-array validation and track verification (bridge, both terminal types)

`cached_keys` and `keys` are validated **identically**, and the **whole** array is
validated before any track is selected:

- Every entry must carry `kid_b64` and `key_b64` strings that each decode (with
  the §8 encoding) to exactly 16 bytes; otherwise a clear bridge error.
- **Two different key values for the same decoded KID** invalidate the whole
  reply, even when the offending KID belongs to a different track.
- **Byte-identical duplicate entries** (same KID *and* same key) are treated as
  **one** entry (deduplicated), not an error.
- An invalid reply ends the session **before** any result is used or written to
  the local cache.

After validation the bridge selects the key for the audio track's KID,
independent of list order:

- A valid `cached_keys` reply without a match → **cache mismatch**: reported,
  session ends, **no** automatic fresh-license attempt.
- A valid `keys` reply without a match → the fresh license has no result for the
  selected track: reported, session ends.
- After a validated, matched terminal result and a clean `finish()`, the bridge
  writes the track's key to the `.wvkey` sidecar (§6) for **both** terminal types,
  so a helper `cached_keys` becomes a local sidecar hit on the next run.

## 6. Terminal vs continuation and local cache precedence

- Every session: `check` → `check_ok` first; any other reply to `check` → fail.
- After `widevine_start`: `license_request` → continuation; `cached_keys` →
  terminal **only if this session's `check_ok` advertised `"cache"`**; any other
  success type (including an unadvertised `cached_keys`) → **fail**.
- After `license_response`: `keys` → terminal; any other type → **fail**.

The `.wvkey` sidecar is audible-rs's own cache and takes precedence: a valid
sidecar matching the track's KID means **no helper process is started** (so no
`check` either). The helper's `cached_keys` is a separate, helper-side cache used
only when the local sidecar misses; its result is written back to the sidecar
(§5), so the next run needs no helper at all.

## 7. Errors (helper → bridge)

An `error` reply uses the transport's reserved shape, with `error_code` and the
optional `error` as **top-level envelope fields** (siblings of `version` and
`message`, not inside `data`): `{"version":1,"message":"error",
"error_code":<code>,"error":<text>?}`. `error_code` is required (stable machine
code); `error` is optional user-safe text. An `error` ends the session. Stderr is
discarded. Widevine domain codes:

| code | meaning |
|---|---|
| `helper_configuration_error` | Required helper configuration is missing, invalid or unreadable. |
| `invalid_request` | The helper cannot use the bridge's request (e.g. a malformed `pssh_b64` or `license_b64`). |
| `provider_unavailable` | The helper could not reach its provider or timed out waiting for it. |
| `provider_rejected` | A provider the **helper itself** contacts rejected the request. Report a more specific cause only when established. |
| `invalid_provider_response` | The provider replied but the reply is unusable or malformed. |

An **unknown** `error_code` is a valid terminal helper error; the bridge shows it
as a general helper error, **not** a protocol error. An Audible `drmlicense`
denial, a track (KID) mismatch, and a local Rust transport timeout (including the
30 s `check` deadline) are reported by the **bridge**, distinct from a
helper-reported `provider_unavailable`. A helper should set a shorter provider
timeout and leave time to serialize, write and flush a structured
`provider_unavailable` before the bridge's 30 s exchange deadline. A cache miss is
a normal continuation via `license_request`, not an error.

## 8. Encoding

All JSON is UTF-8.

- `pssh_b64`, `challenge_b64`, `license_b64`, `kid_b64`, `key_b64`: **standard**
  base64 (RFC 4648 standard alphabet **with** padding, **not** URL-safe), of the
  single binary value, with no embedded whitespace.
- Each `kid_b64` and `key_b64` decodes to exactly **16 bytes** (the KID and the
  AES-128 content key). Widevine/CENC carries per-sample IVs in the media, so no
  IV is exchanged.

## 9. Conformance

A helper MUST implement `check` (→ `check_ok` with `api:"widevine"`, a required
`contract`, and a required `capabilities` array), and `widevine_start` (→ at least
`license_request`, then `keys` after `license_response`). `cached_keys` is
OPTIONAL, gated by the `"cache"` capability in the **current session's**
`check_ok`. audible-rs runs `check` at `account widevine set --helper` **and** at
the start of every session; it refuses at set, and aborts the session at download,
when `check_ok` is missing or malformed, has `api != "widevine"`, or reports a
`contract` other than `1`. Only the configured command is stored; the `check`
result is not.

An interoperability test should exercise both terminal replies with a valid
selected entry alongside a malformed or conflicting entry for an unrelated KID;
both replies must be rejected (§5).

## 10. Relationship to the native CDM path

The Widevine key source is **either** a local `.wvd` CDM (`widevine_cdm`) **or**
this external helper (`widevine_helper`), never both at once: an account
configures one, and configuring one is refused while the other is set. The helper
replaces only the key-acquisition step — manifest parsing, track selection, the
`drmlicense` request, CENC decryption, the `.wvkey` sidecar and all media handling
are shared with the CDM path. Spatial (Atmos) selection happens before the
manifest and helper exchange; this contract leaves it separate and makes **no L1
claim** for the helper, so a spatial request is left for Audible to grant or deny
rather than downgraded locally. The generic transport (`helper.rs`, envelope v1)
is shared with FairPlay and unchanged.
