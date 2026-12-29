# gnap-caep-risc

Server-side GNAP client. Import `gnap_caep_risc`. The public class is `GnapClient`.

```python
gnap = GnapClient.from_file("gnap.json")
started = gnap.request_grant()
done = gnap.finish_redirect(query, [started.pending.id])
```

`resolve_config` and `read_config_file` load the same JSON keys as the Node library. Methods are snake_case.

## Tests

```bash
docker build --target test .
```

The `test` stage, in `python:3.15-slim`, runs `pip install --no-cache-dir -r requirements-pep.txt ".[dev,pep]" && pytest`. `iya-pep` is the optional `pep` extra. `pyproject.toml` names the lowest release that works (`iya-pep>=0.1.0`), and `requirements-pep.txt` pins the release the suite is tested with (`iya-pep==0.1.0`), by version from PyPI, never a git commit or a branch; bump the pin there. `tests/test_pep_pin.py` holds both. The `build` stage installs the same pin so the demo image can import `iya_pep`. A fetch that fails is left failed; do not retry. GitHub Actions on a push uses `docker build --target test .`. Do not run pytest on the host. The demo image does not run the suite.

Tests use an in-process stub on 127.0.0.1. They do not start iya-sts. `tests/test_authzen.py` and the PEP cases in `tests/test_pep.py` need the installed `iya-pep` package. They do not skip when it is missing.

`python3 scripts/live_iya_sts.py` runs the install script in a scratch copy of this checkout (it writes the `tlsCa` chain), then builds the demo image (which carries the chain), starts it with `TLS_CA_REFRESH=0` and no CA mount, signs in to iya-sts, and checks a credential-change event and a session-revoked event on `GET /live-status`. `--pep` adds the central-then-local demo checks, `/attribute-protected`, and the policy-change-via-event check. `--ui` runs `scripts/live_ui_browser.py` in the Dockerfile `ui-browser` stage. The nightly workflow runs the unit suite and that script once every 24 hours, without `--pep`. Its default ports are 18542 (iya-sts) and 18642 (demo); it refuses 3000, 8081 and 18481-18495. Push CI stays the unit suite. Do not run the live script against a live iya-sts from the unit job.

## Client state

`docs/session-state.md` is the page; keep it in step with the code. The library keeps no token cache (the application keeps its grants). `ssf/session.py`'s `MemorySessionIndex` is a `token_cache.SealedCache` (AES-256-GCM envelopes, AAD `iya-token-cache/v1` + namespace + slot + kid, HMAC slot keys, `sub`/`email`/`sid` indexes in the same store, the absolute lifetime (30 days; the idle timeout is off by default: the receiver's lookups are not a use, so an unread entry would expire before a revocation finds it) and `expires_at` checked at read, compare-and-set writes) over a `MemoryRecordStore` with the store's own `RandomCacheKeyProvider` (`store.key_provider()`, so indexes over one store share it) by default; `_make_room` evicts by the store's creation order (`oldest_entry()`), never by decrypting; an unknown kid is a miss that keeps the entry, a provider error is raised, versions start at a random 63-bit generation; `TrackedSession` prints a hash of its local id; `store=` and `cache_key_provider=` share it between processes. `GnapClient.rotate` is single-flight per manage token (`_rotations`, results kept `ROTATION_KEPT_SEC`, pruned by `rotate`, `ensure_fresh` and `decide_grant`). The revoked register holds SHA-256 of the continuation URI. `Grant`, `Continuation`, `PendingGrant` and `ResolvedConfig` redact in `repr`. `identifier-changed` is neither requested nor ending by default (backwards compatible); `OPTIONAL_ENDING_EVENTS` is the opt-in to end on `credential-change`, `token-claims-change` and `identifier-changed`. `harden_process()` is opt-in, never called by the library.

## Signatures

The README's [Signature algorithms](docs/algorithms.md#signature-algorithms) section is the one list of what the library verifies (Security Event Tokens and the GNAP `id_token` assertion, through `verify_compact_jws` and `src/gnap_caep_risc/sigalgs.py`), with its runtime (`joserfc` 1.8.0 or later, `cryptography` 50 or later, `pqcrypto`). Change it with the code.

`src/gnap_caep_risc/jose.py`'s `ALGORITHMS` is the one place a JWS algorithm's provider is chosen: `standard` is joserfc (parsing, header checks, the per-call allow-list, JWK import, and the RSA, ECDSA and EdDSA models), `iya` is this library's own code (`sigalgs.py` verifies, `signer.py` signs ML-DSA, SLH-DSA and the composites), registered as joserfc algorithm models once, at import, in `jose._Registry`, which has its own copy of joserfc's table and is never changed per call. The policy (allow-list, no `crit`, key by `kid`, key fit, RSA size, signature length) stays in `ssf/jws.py` and `sigalgs.py`, above both. To move a row to `standard` when joserfc releases it, edit its row and `tests/test_jose_table.py`'s `IYA_ROWS`; that test fails when the installed joserfc gains an `iya` algorithm. Do not use `authlib.jose` or `python-jose`. `jose._Registry` sets every size limit (`MAX_*_OCTETS`) and never uses `warnings.catch_warnings` (not thread-safe); joserfc's exception text never reaches a caller's message. `tests/test_signature_algorithms.py` holds it: it runs the iya-sts interop vectors in `tests/fixtures/sig-interop` (regenerate them with `sig-interop-vectors/generate.mjs`) and fails when an algorithm in `SUPPORTED_JWS_ALGS` has no passing vector.

The same section's "Signed by the library" table (the client instance key's `httpsig`, `jwsd` and `mtls` proofs: `signer.py` (every algorithm, key loading), `keys.py` `load_client_key`/`sign_raw`, `httpsig.py`, `jwsd.py`, `x509gen.py`; `tests/test_outbound_signing.py` signs with every offered algorithm and, with `OUTBOUND_ARTIFACTS=<dir>`, writes the requests for iya-sts's harness; post-quantum GNAP key proofs are pending rcbj/iya-sts#2709) and the README's [Encryption algorithms](docs/algorithms.md#encryption-algorithms) section (none: the library encrypts and decrypts nothing) are read from the code. Change them with it.

## Layout

- `src/gnap_caep_risc/` the client, key proofs (mtls, httpsig, jwsd), `pep.py` (the embedded PEP, which imports `iya_pep` and does not vendor it), and `ssf/` (one poll stream)
- `tests/` config, subject, client, the Shared Signals receiver, `test_pep.py`, `test_authzen.py` with `authzen_cases.json`, and `test_trust_chain.py` (the install script writes the whole chain to `tlsCa`'s path; the library trusts an HTTPS server through that file)
- `demo/app.py` the HTTP demo, including `/attribute-protected`, `/orders/<id>` and `/pep-status` when a `pep` section is configured; `demo/gnap.json` the sample configuration (no `pep` section until the install script's `--pep`)
- `docs/remote-pep.md` how to configure and call the embedded PEP
- `scripts/configure_iya_sts.py` registers the app, and with `--pep` the PEP account, key, catalogue row and policy; it writes the listener CA trust chain to the file `tlsCa` names; `scripts/trust_chain.py` holds `save_trust_chain()` and refreshes that file; `scripts/redirects.py` supports it; `scripts/live_ui_browser.py` is the Playwright check
- Scripts never print a secret: a generated test-user password goes to `demo/generated/<user>.password` (created 0600) and only the path is printed; `--dry-run` does not read the client key and does not print request bodies; no trace line carries a URL or value derived from a password; secrets reach `docker run` as `-e NAME` from the child environment; every `ssl.SSLContext` sets `minimum_version = TLSv1_2`

## The iya-sts trust chain (`tlsCa`)

`tlsCa` in `demo/gnap.json` names the iya-sts TLS listener CA trust chain the library trusts. The default is `generated/idp-ca.pem`, relative to `demo/`. The value may also be `file:<path>`, `env:<NAME>`, or the PEM itself. The library adds every certificate in it to the default trust store.

`scripts/configure_iya_sts.py`, the install script, writes that file. It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image. Rebuild the image after running the install script against a different iya-sts. `.dockerignore` admits only that file from `demo/generated`. The client key and certificate stay out of the image; compose mounts `demo/generated` for them. A build with no chain file yet (a fresh clone, CI) still succeeds; the image then has no `tlsCa` file.

The mechanism is `COPY demo demo` plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, BuildKit fails on the missing `demo/generated` and the classic builder fails with "no source files were specified". A directory COPY of `demo/` (which always exists) succeeds in both.

The container entrypoint also refreshes the file from the authorization server at start, because a development iya-sts makes a new CA when it restarts. A failed refresh keeps the file from the build. `TLS_CA_REFRESH=0` turns the refresh off. `python scripts/trust_chain.py --config demo/gnap.json` refreshes it by hand.

## Demo

`PORT` defaults to 3000 and is the bind port. Loopback redirect and finish URLs follow `PORT`. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. `GET /healthz` returns `ok`. `GET /live-status` reports whether this process is signed in and the Shared Signals events it has accepted, without tokens. `ssf.pollIntervalMs` is a millisecond interval. Do not bind port 3000 or 8081 while something else is already using them.

## Signals

Omitted or `true` keeps CAEP and RISC on, and the resolved configuration omits `signals`. `false` does not start the receiver, does not require transmitter metadata, drops `ssf.read` and `ssf.manage`, and is kept on the resolved configuration. Anything else raises `signals must be true or false`.

## License

MIT. Copyright (c) 2026 Iya CyberSecurity Solutions, LLC.

`develop` and `main` must be the same commit. A pull request merged into `main` publishes the package to PyPI after the test workflow succeeds on that commit. A direct push does not. There is no API token: PyPI Trusted Publishing trades the workflow's GitHub OIDC token for a short-lived upload token, from the `pypi` environment, and PyPI holds the publisher for this repository and `publish.yml`. A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.
