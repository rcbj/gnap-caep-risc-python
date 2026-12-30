---
title: Client state
---

# Client state

The GNAP client holds no session token cache: `finish_redirect`, `finish_push`, `rotate` and `ensure_fresh` hand the application its grants, and the application keeps them. The state the library itself keeps is the Shared Signals receiver's **session index**, the **grants in progress** (until the browser comes back), the **revoked-grant register** behind `decide_grant`, and the **rotations** in flight. How it keeps them is below.

## Defaults

Everything that needs nothing outside the process is on; everything that needs the application's own infrastructure is off until the application configures it.

| Feature | Default | Option |
|---|---|---|
| Session index entries sealed with AES-256-GCM | On, with a random key the built-in store makes and keeps (indexes over one store object share it) | `MemorySessionIndex(store=..., cache_key_provider=...)` for a store several processes share |
| Hashed slot keys | On: HMAC-SHA-256 with the provider's index key, SHA-256 with no provider | — |
| Revoked-grant register holds a hash of the continuation URI | On | — |
| Idle timeout | Off | `idle_timeout_ms` (milliseconds) |
| Absolute lifetime | 30 days | `absolute_lifetime_ms`, `0` turns it off |
| Ending sessions on `credential-change`, `token-claims-change` and `identifier-changed` | Off, as in earlier releases; each is handled when delivered | `end_on=[*DEFAULT_ENDING_EVENTS, *OPTIONAL_ENDING_EVENTS]`, and request `identifier-changed` with `events_requested=[*DEFAULT_EVENTS_REQUESTED, EVENT.identifier_changed]` |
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

AES-256-GCM comes from `cryptography` (`AESGCM`), with a fresh random nonce on every write. The additional authenticated data is the length-prefixed (4-byte big-endian length, then the bytes) UTF-8 of `iya-token-cache/v1`, the namespace (`gnap-caep-risc/sessions`), the hashed slot key and `kid`: an envelope copied to another slot, namespace or key id does not open. An entry that does not open (tampering, a malformed envelope, a plaintext record while a key is configured) is no session: it is deleted, and `get()` answers `None`. An entry sealed under a key id the provider does not know is a miss and is **kept**, so during a rolling key rotation a process that has not yet got the new key, or has already dropped the old one, loses nothing; `remove()` and a Shared Signals removal still delete it. An error the key provider raises (a KMS that cannot be reached) is raised to the caller and deletes nothing.

Each entry's `version` starts at a random 63-bit number and goes up by one on every write, so a compare-and-set that holds the version of a session that was removed and tracked again under the same local id fails. The base64url fields are decoded strictly: the URL-safe alphabet, no padding. A `TrackedSession` prints a short hash of its local id, never the id.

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

A store you supply with no provider keeps the entries unencrypted (`{"v": 0, ...}`) and the library logs one warning naming `cache_key_provider`. The warning is logged once per process. A store without `compare_and_set` gets get-check-set under a lock held per store object (every index over that store object in the process shares it), which is atomic within one process only.

## Hashed slot keys

The store never sees a local session id, a person, an email address or a provider session. An entry's slot is `base64url(HMAC-SHA-256(index_key, local_id))`, or `base64url(SHA-256(local_id))` with no provider; the indexes by person (`sub`), email and provider session (`sid`) are slots `i.` + `base64url(HMAC-SHA-256(index_key, kind + "\0" + value))` holding only the slots they list, sealed like any entry. The revoked-grant register holds `base64url(SHA-256(continuation URI))`.

## Lifetimes

Each entry carries `created_at` and `last_used_at`, checked at every read beside the session's own `expires_at`: an entry unused for longer than the idle timeout, older than the absolute lifetime, or past its end, is deleted and read as no session.

**The idle timeout is off by default.** The receiver's lookups are not a use, so with an idle timeout an entry the application never reads would expire, and a later Shared Signals revocation could no longer find that session. Turn it on (`idle_timeout_ms`) only when the application reads the index on every request. The absolute lifetime (30 days) stays on.

`get()` is a use; the receiver's lookups and `snapshot()` are not. There are no timers; `last_used_at` is written back at most once a minute by compare-and-set. `max_sessions` (100 000) still bounds the built-in store at the insert: the oldest entry goes, found in constant time from the store's own creation order of slots (no identifier, nothing decrypted).

**A session without an end of its own** (no `expires_at`) is dropped from the index by the absolute lifetime after 30 days, and a Shared Signals event after that no longer finds it. Set `absolute_lifetime_ms` to the longest session the application keeps, or `0` to turn it off.

An entry is listed in its person, email and provider-session indexes before it is written and again after, so a removal by person that runs while it is being tracked still finds it.

## Rotation

`rotate(grant)` (and `ensure_fresh`, which calls it) sends one rotation per access token: callers that arrive while it is in flight, or within a minute after with the same grant, get its result rather than presenting the manage token again (RFC 9635 makes the old token unusable once it has been rotated). A rotation that fails is tried again by the next caller. A kept result, and the tokens in it, is dropped once its minute is over, by the next `rotate`, `ensure_fresh` or `decide_grant`. The application still keeps the grant it is given; the library does not.

## Shared Signals

The receiver ends the sessions the event names and removes them from the index, through its store:

| Event | Ends |
|---|---|
| CAEP `session-revoked` | that provider session when the subject names one, else every session of the person |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` | every session of the person (as before) |
| CAEP `credential-change`, `token-claims-change`, RISC `identifier-changed` | nothing, as before: handled when delivered, but not ending a session by default, and `identifier-changed` is not requested by default, so the defaults are those of earlier releases. Opt in with `end_on=[*DEFAULT_ENDING_EVENTS, *OPTIONAL_ENDING_EVENTS]`, and add `EVENT.identifier_changed` to `events_requested` |


## Rolling key rotation, contention, and upgrades

- **An index record under a key this process does not hold** raises `KeyUnavailableError` (from `gnap_caep_risc.token_cache`): a look-up by person, email or provider session is never read as "nobody", and a write never overwrites a listing another process made. During a key rotation give every process every key still in use (the old ones by `kid`, the new one current) before any process writes with the new key.
- **A write that keeps losing its compare-and-set** gives up after a small bound and raises `CacheContentionError`, rather than making thousands of round trips to the store.
- **Versions** are integers below 2^52, so they stay exact in JSON, BSON and a signed 64-bit column.
- **An entry's listings** are written before the entry and again after it, on a new entry and on a replacement alike, so a failure part-way never leaves an entry that a revocation cannot find.
- **A pending grant's id** is 32 random bytes of its own, safe to keep in a cookie or a URL. The interaction nonces stay inside the client, keyed by that id, and are in no attribute, `vars()`, pickle or `repr` of the `PendingGrant`. `pending.client_nonce` and `pending.server_nonce` are deprecated and always `None`.
- **An email is matched only when verified**: `tracked_from_person()` records a session's email only when the person's claims carry `email_verified: true` (`Person.email_verified`; the JSON `true` only, not the string `"true"`). An application that builds its own tracked session sets the email only when it is verified.
- **Stopping a subscription** after the last of a person's sessions ends asks the index by person (or email), not for every session.
- **An account-wide event naming one session** (a complex subject with `user` and `session`) ends every session of the user; only CAEP `session-revoked` is narrowed to the session it names.

## Redaction

`Grant`, `Continuation` and `PendingGrant` print no access, manage or continuation token; `TrackedSession` prints only its local id. The resolved configuration's `repr` replaces the client key and every secret; key providers, the index and its store print no key and no entry. No log line or error message carries a token or a key.

## Wiping memory

Python cannot wipe memory reliably: `bytes` and `str` are immutable, the interpreter may copy them, and they are freed when the garbage collector decides. `harden_process()` sets `RLIMIT_CORE` to 0 and, on Linux, `PR_SET_DUMPABLE` to 0, so a crash writes no core file holding keys or tokens; it changes the whole process, so the library never calls it, and the application decides.
