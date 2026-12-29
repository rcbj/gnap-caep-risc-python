---
title: Client state
---

# Client state

The GNAP client holds no session token cache: `finish_redirect`, `finish_push`, `rotate` and `ensure_fresh` hand the application its grants, and the application keeps them. The state the library itself keeps is the Shared Signals receiver's **session index**, the **grants in progress** (until the browser comes back), the **revoked-grant register** behind `decide_grant`, and the **rotations** in flight. How it keeps them is below.

## Defaults

Everything that needs nothing outside the process is on; everything that needs the application's own infrastructure is off until the application configures it.

| Feature | Default | Option |
|---|---|---|
| Session index entries sealed with AES-256-GCM | On, with a random key made when the index is built | `MemorySessionIndex(store=..., cache_key_provider=...)` for a store several processes share |
| Hashed slot keys | On: HMAC-SHA-256 with the provider's index key, SHA-256 with no provider | — |
| Revoked-grant register holds a hash of the continuation URI | On | — |
| Idle timeout | Off | `idle_timeout_ms` (milliseconds) |
| Absolute lifetime | 30 days | `absolute_lifetime_ms`, `0` turns it off |
| Ending sessions on `credential-change` and `token-claims-change` | Off | `end_on=[*DEFAULT_ENDING_EVENTS, *CREDENTIAL_ENDING_EVENTS]` |
| The session's own end (`expires_at`) | Checked at read, as before | — |
| Single-flight rotation | On | — |
| Compare-and-set writes | On in the built-in store | `compare_and_set` on a store you supply |
| Removal on Shared Signals events | On once the application runs a `SignalsReceiver`; nothing changes without one | `end_on=` |
| Redaction | On | — |
| Key-bound tokens | Unchanged: `keyProof` (`httpsig`, `jwsd`, `mtls`), `requireBoundTokens` | — |
| Core-dump hardening | Off | `harden_process()` |

## Sealed entries

Each tracked session is an envelope in a store of records:

```json
{"v": 1, "kid": "...", "nonce": "<12 random bytes, base64url>", "ct": "<ciphertext and tag, base64url>", "version": 3}
```

AES-256-GCM comes from `cryptography` (`AESGCM`), with a fresh random nonce on every write. The additional authenticated data is the length-prefixed (4-byte big-endian length, then the bytes) UTF-8 of `iya-token-cache/v1`, the namespace (`gnap-caep-risc/sessions`), the hashed slot key and `kid`: an envelope copied to another slot, namespace or key id does not open. An entry that does not open (a wrong or retired key, tampering, a plaintext record while a key is configured) is no session: it is deleted, and `get()` answers `None`.

## Key providers and a shared store

By default the index lives in this process's memory (`MemoryRecordStore`) and is sealed with a `RandomCacheKeyProvider`: 32 random bytes held only in memory, never exported or logged.

To share the index between processes, so that a Shared Signals event one process receives ends the person's sessions in all of them, pass a store (`get(slot)`, `set(slot, record)`, `delete(slot)`, optionally `compare_and_set(slot, expected_version, record)`, and `slots()` for `snapshot()`) and a key provider every process has:

```python
from gnap_caep_risc import MemorySessionIndex, SignalsReceiver, StaticCacheKeyProvider

keys = StaticCacheKeyProvider({"2026-12": key_bytes}, "2026-12", index_key=index_bytes)
index = MemorySessionIndex(store=RedisRecords(), cache_key_provider=keys)
receiver = SignalsReceiver(transmitter, on_end_sessions, session_index=index)
```

`CallbackCacheKeyProvider(current=..., by_id=..., index_key=...)` (or a subclass of `CacheKeyProvider`) fetches keys from a KMS or a secret manager; the library takes no KMS or store SDK as a dependency. To rotate, add the new key, make it current, and keep the old one until its entries have expired; keep `index_key` the same, since a new one changes every slot.

A store you supply with no provider keeps the entries unencrypted (`{"v": 0, ...}`) and the library logs one warning naming `cache_key_provider`. A store without `compare_and_set` gets get-check-set under a lock in the process, which is atomic within one process only.

## Hashed slot keys

The store never sees a local session id, a person, an email address or a provider session. An entry's slot is `base64url(HMAC-SHA-256(index_key, local_id))`, or `base64url(SHA-256(local_id))` with no provider; the indexes by person (`sub`), email and provider session (`sid`) are slots `i.` + `base64url(HMAC-SHA-256(index_key, kind + "\0" + value))` holding only the slots they list, sealed like any entry. The revoked-grant register holds `base64url(SHA-256(continuation URI))`.

## Lifetimes

Each entry carries `created_at` and `last_used_at`, checked at every read beside the session's own `expires_at`: an entry unused for longer than the idle timeout, older than the absolute lifetime, or past its end, is deleted and read as no session.

**The idle timeout is off by default.** The receiver's lookups are not a use, so with an idle timeout an entry the application never reads would expire, and a later Shared Signals revocation could no longer find that session. Turn it on (`idle_timeout_ms`) only when the application reads the index on every request. The absolute lifetime (30 days) stays on.

`get()` is a use; the receiver's lookups and `snapshot()` are not. There are no timers; `last_used_at` is written back at most once a minute by compare-and-set. `max_sessions` (100 000) still bounds the built-in store at the insert: expired sessions go first, then the oldest.

## Rotation

`rotate(grant)` (and `ensure_fresh`, which calls it) sends one rotation per access token: callers that arrive while it is in flight, or within a minute after with the same grant, get its result rather than presenting the manage token again (RFC 9635 makes the old token unusable once it has been rotated). A rotation that fails is tried again by the next caller. The application still keeps the grant it is given; the library does not.

## Shared Signals

The receiver ends the sessions the event names and removes them from the index, through its store:

| Event | Ends |
|---|---|
| CAEP `session-revoked` | that provider session when the subject names one, else every session of the person |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` | every session of the person (as before) |
| RISC `identifier-changed` | every session of the person: they are indexed under the identifier that changed. New, and now requested by default |
| CAEP `credential-change`, `token-claims-change` | nothing, as before. Opt in with `end_on=[*DEFAULT_ENDING_EVENTS, *CREDENTIAL_ENDING_EVENTS]` |

## Redaction

`Grant`, `Continuation` and `PendingGrant` print no access, manage or continuation token; `TrackedSession` prints only its local id. The resolved configuration's `repr` replaces the client key and every secret; key providers, the index and its store print no key and no entry. No log line or error message carries a token or a key.

## Wiping memory

Python cannot wipe memory reliably: `bytes` and `str` are immutable, the interpreter may copy them, and they are freed when the garbage collector decides. `harden_process()` sets `RLIMIT_CORE` to 0 and, on Linux, `PR_SET_DUMPABLE` to 0, so a crash writes no core file holding keys or tokens; it changes the whole process, so the library never calls it, and the application decides.
