# FairPlay external licensing helper — contract v1

Authoritative wire contract between audible-rs (the **bridge**) and the account's
configured FairPlay licensing **helper**. Layered on the generic helper transport
(envelope version 1). This document defines the FairPlay message vocabulary and
which reply finishes the workflow. It does not describe any helper's internals.

*(Rev 5: `fairplay_start` carries an optional `asin` — a title label the helper
may record alongside a cached key; it is never an input to key selection or to the
cache-hit decision (both stay keyed on `content_id`). Additive and
contract-compatible: a helper predating it simply ignores the field, so `contract`
stays `1`. Rev 4: explicit `check`/`check_ok` field rules; `check` is
exchange-terminal, not session-terminal; narrowed the "stale binary" claim;
clarified helper key material vs the per-request grant certificate; pinned the
`content_id` binding of both terminal replies. Rev 3: `check` at `set` and at every
session start, never persisted, `contract` required each time.)*

## 1. Layering and versioning

Two independent versions apply:

- **Transport / envelope version = 1** — the JSON-Lines framing owned by the
  generic transport: one UTF-8 JSON object per line, `\n`-terminated, `version`
  on every line, `message` type, object `data`, optional opaque `state`, the
  `error` reply shape, 1 MiB line cap, a 30 s per-exchange and shutdown deadline,
  EOF-on-stdin shutdown. Shared by **all** DRM helpers. A helper must speak it.
- **FairPlay contract version = 1** — this document: the FairPlay message types
  and terminal/continuation rules. **Independent** of the transport version and
  of other DRM contracts (e.g. Widevine). Reported in every `check_ok`. This rev
  defines `contract == 1`; the bridge accepts exactly that value.

A helper must satisfy **both**: the envelope validates itself on every line; the
FairPlay contract is validated via `check` — both at `account fairplay set` and
at the start of **every** helper session, before the first `fairplay_start`.

`state` is unused in FairPlay v1: the helper holds all per-session context in its
own process memory between messages and never round-trips `state`.

## 2. Session model

One helper process per licensing session, started through the account's
configured command with **no** mode argument. One exchange outstanding at a time.
The **bridge** decides which reply is terminal. `error` ends the session. EOF on
stdin tells the helper to exit cleanly. Every session opens with `check`.

Responsibility split:

- **audible-rs (bridge):** ASIN→title; selecting the track and its `content_id`;
  the authenticated Audible `drmlicense` request; the local `.fpkey` sidecar
  cache (evaluated **before** any helper process starts); all result
  verification, sidecar writing, and user-facing diagnosis, including an
  Audible-side rejection of the license request.
- **helper:** its own provider credentials / key material (in its own
  configuration); SPC generation; opening the CKC into the content key + IV; its
  own optional cache; structured errors. The FairPlay **service certificate is
  supplied per request** in `fairplay_start.cert` (it comes from the Audible
  grant), not held in helper config; how the helper uses or pins it is the
  helper's concern (`cert_stale` reports stale pinned material). The helper never
  returns secrets other than the final content key + IV.

## 3. Messages

### 3.1 `check` — capability + version handshake (side-effect-free, no network)

| Direction | message | data |
|---|---|---|
| bridge → helper | `check` | `{ "api": "fairplay" }` |
| helper → bridge | `check_ok` | `{ "api": "fairplay", "contract": <u32>, "capabilities": [<string>...] }` |

Field rules:

- `check.data.api` is **required** and is `"fairplay"` for this path (it lets a
  multi-DRM executable know which API is probed).
- `check_ok.api` is **required** and MUST equal the requested `api`.
- `check_ok.contract` is **required**: the FairPlay contract version the helper
  will speak for the rest of this session. This rev accepts **`1` only**.
- `check_ok.capabilities` is a **required** JSON array of strings (empty `[]` is
  valid). Advertising `"cache"` **permits** a `cache_hit` this session (it does
  not promise one). Unknown capability strings are ignored.
  - `capabilities` lists **only optional** features that change the protocol
    flow — today just `"cache"`. The mandatory operations (producing an SPC and
    opening the CKC) are **not** capabilities: they are guaranteed by
    `api:"fairplay"` + `contract:1` and MUST never be listed here. A capability
    is something the bridge branches on; a mandatory operation is simply assumed.

Next action (not session-terminal — `check_ok` ends only the `check` exchange):
after sending `check_ok` the helper flushes and waits for either EOF (at
`account fairplay set`) or `fairplay_start` (at a download) on the **same**
process. `check` MUST NOT contact the provider or need per-title inputs.

**Always run, never persisted:** `check` is the first message of **every** helper
session — the one-shot session at `account fairplay set` (start → `check` →
`finish`) and every download session (start → `check` → `fairplay_start` → …).
Only the configured command is stored (it is the account config); the `check`
result (`api`/`contract`/`capabilities`) is **not** persisted and is re-validated
each session from that session's own `check_ok`. Consequence: an **incompatible**
helper is rejected on its next invocation (a compatible replacement passes); the
process that reports the capabilities is the one that then serves the download,
so the gate cannot drift mid-session. Measured extra round-trip: ~0.5 ms per
session (negligible beside the key exchange and the download).

### 3.2 `fairplay_start` — begin a title's key acquisition

| Direction | message | data |
|---|---|---|
| bridge → helper | `fairplay_start` | `{ "serial", "content_id", "cert", "asin" }` |

- `serial`: registered device serial (string).
- `content_id`: the track's FairPlay content id (§7). String.
- `cert`: the FairPlay service certificate from the Audible grant (base64).
- `asin`: the title the exchange belongs to (§7). String, **informational**: the
  bridge always sends it, but a helper MAY ignore it. A helper that keeps its own
  cache MAY store it next to the key as a human-readable label, so a cached
  `content_id` can later be traced to a title. It MUST NOT be used to select a
  key, to form the cache key, or to decide a `cache_hit` — those are keyed on
  `content_id` alone (§5, §8).

Success reply is **exactly one of**:

| message | data | kind |
|---|---|---|
| `spc_created` | `{ "spc" }` | **continuation** |
| `cache_hit` | `{ "content_key", "content_iv", "content_id" }` | **terminal** |

- `spc_created`: `spc` is the SPC challenge (base64). The bridge performs the
  Audible `drmlicense` request and then sends `fairplay_license`.
- `cache_hit`: the helper already holds the key for this `content_id` (its own
  cache). The bridge **skips** the Audible request, verifies `content_id` (§5),
  and `finish()`es. Accepted only when **this session's** `check_ok` advertised
  `"cache"`; **an unadvertised `cache_hit` is an unexpected type and is rejected**
  (§4). If the helper's cache does not cover the requested `content_id`, it MUST
  reply `spc_created` (fall through), never a non-matching `cache_hit`. The
  `content_id` returned is the one **stored with the cached key** (the helper
  must not blindly echo the request's).

### 3.3 `fairplay_license` — deliver the provider reply

| Direction | message | data |
|---|---|---|
| bridge → helper | `fairplay_license` | `{ "ckc" }` |
| helper → bridge | `key_ready` | `{ "content_key", "content_iv", "content_id" }` (**terminal**) |

- `ckc`: the license server's CKC reply (base64), from the Audible `drmlicense`
  response. The `content_id` returned is the one the fresh key is for (the
  `fairplay_start.content_id` of this session). The bridge verifies it (§5),
  then `finish()`es.

## 4. Terminal vs continuation (bridge rules)

- Every session: `check` → `check_ok` first; any other reply to `check` → fail.
- After `fairplay_start`: `spc_created` → continuation; `cache_hit` → terminal
  **only if this session's `check_ok` advertised `"cache"`**; any other success
  type (including an unadvertised `cache_hit`) → **fail**.
- After `fairplay_license`: `key_ready` → terminal; any other type → **fail**.
- An unexpected success type for the current step is rejected **before** its
  `data` is deserialized: a wrong type is never trusted even if its fields fit.
  (The expected type per step is the bridge's, decoupled from the request name.)

## 5. Result verification (bridge, both terminal types)

`cache_hit` and `key_ready` are validated **identically**:

- The bridge checks the returned `content_id` equals the selected track's
  `content_id` by exact string equality (ASIN picks the title; `content_id`
  picks the track). For `key_ready` the returned id is the session's
  `fairplay_start.content_id`; for `cache_hit` it is the id stored with the
  cached key.
- `cache_hit` with a non-matching `content_id` → **cache mismatch**: reported,
  session ends, **no** automatic fresh-license attempt.
- `key_ready` with a non-matching `content_id` → the fresh license has no result
  for the selected track: reported, session ends.
- `content_key` and `content_iv` must each be exactly 32 lowercase hex digits
  (16 bytes); otherwise a clear bridge error.
- After a validated terminal result and a clean `finish()`, the bridge writes the
  key, IV and `content_id` to the `.fpkey` sidecar (§8) for **both** terminal
  types, so a helper `cache_hit` becomes a local sidecar hit on the next run.

## 6. Errors (helper → bridge)

An `error` reply uses the transport's reserved shape, with `error_code` and the
optional `error` as **top-level envelope fields** (siblings of `version` and
`message`, not inside `data`): `{"version":1,"message":"error",
"error_code":<code>,"error":<text>?}`. `error_code` is required (stable machine
code); `error` is optional user-safe text. An `error` ends the session. FairPlay
domain codes:

- `helper_configuration_error` — helper config missing/invalid (e.g. an
  unreadable key or credential file).
- `invalid_request` — the helper cannot process the request (e.g. a malformed
  `cert`, `content_id`, or `ckc`).
- `provider_unavailable` — could not reach the provider or no timely reply.
- `provider_rejected` — a provider the **helper itself** contacts rejected the
  request. (An Audible `drmlicense` rejection is normally an audible-rs-side
  error, since the bridge performs that request.)
- `invalid_provider_response` — the provider replied but the reply is unusable.
- `cert_stale` — pinned certificate material is stale.
- `ckc_rejected` — the CKC could not be opened.
- `no_session` — `fairplay_license` arrived without a prior `fairplay_start` on
  this process.

An **unknown** `error_code` is a valid terminal helper error; the bridge shows it
as a general helper error, **not** a protocol error. A local Rust session timeout
(including the 30 s `check` deadline) is **distinct** from a helper-reported
`provider_unavailable`.

## 7. Encoding

All JSON is UTF-8.

- `spc`, `cert`, `ckc`: **standard** base64 (RFC 4648 standard alphabet **with**
  padding, **not** URL-safe), of the single binary value, with no embedded
  whitespace.
- `content_key`, `content_iv`: exactly 32 **lowercase** hex digits (the 16-byte
  value).
- `content_id`: the bare content id **as audible-rs holds it** — the id from the
  media's `skd://` URI with the scheme prefix **stripped** (e.g.
  `a89847ec-cf1b-4d2c-a686-434954f7ed3c`), the same string stored in the `.fpkey`
  sidecar and compared by exact string equality. No `skd://` prefix on the wire.
- `asin`: the title's Audible ASIN as audible-rs holds it (e.g. `B0DKPDZDVR`), a
  plain UTF-8 string. Opaque to the contract: the bridge does not constrain its
  shape and a helper that records it stores it verbatim.

## 8. Local cache precedence

The `.fpkey` sidecar is audible-rs's own cache and takes precedence: a valid
sidecar matching the track's `content_id` means **no helper process is started**
(so no `check` either). The helper's `cache_hit` is a separate, helper-side cache
used only when the local sidecar misses; its result is written back to the
sidecar (§5), so the next run needs no helper at all.

## 9. Conformance

A helper MUST implement `check` (→ `check_ok` with `api:"fairplay"`, a required
`contract`, and a required `capabilities` array), `fairplay_start` (→ at least
`spc_created`), and `fairplay_license` (→ `key_ready`). `cache_hit` is OPTIONAL,
gated by the `"cache"` capability in the **current session's** `check_ok`.
audible-rs runs `check` at `account fairplay set` **and** at the start of every
session; it refuses at set, and aborts the session at download, when `check_ok`
is missing or malformed, has `api != "fairplay"`, or reports a `contract` other
than `1`. Only the configured command is stored; the `check` result is not.

## 10. Relationship to today's contract (migration note)

Today's helper uses `build`→`build{spc}` and `open`→`open{content_key,content_iv}`
with no `check` and no `cache_hit`, and the bridge checks `reply.message ==
request.message`. v1 is a coordinated **breaking** change of the FairPlay
vocabulary (rename to intent/outcome names, add `check` at the start of every
session, add optional `cache_hit`, add `content_id` to terminal results, replace
the echo check with a per-step expected-type check). The bridge and every helper
implementation move to it together. The generic transport (`helper.rs`, envelope
v1) is unchanged.
