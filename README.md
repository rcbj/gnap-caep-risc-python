# gnap-caep-risc

A server-side [GNAP](https://www.rfc-editor.org/rfc/rfc9635) client. The key is registered by value and proved with mutual TLS, an HTTP message signature, or a detached JWS. Access tokens are key-bound; a bearer token is refused. One Shared Signals poll stream carries CAEP and RISC events.

The private key stays in this process. The same `gnap.json` shape as the Node library loads: the JSON keys are identical.

## Build and tests

```bash
docker build --target test .
```

The `test` stage runs `pip install --no-cache-dir -r requirements-pep.txt ".[dev,pep]" && pytest` in `python:3.15-slim`. GitHub Actions on a push uses that command. Do not run pytest on the host. The demo image does not run the suite.

Those tests use an in-process stub. They do not start iya-sts. `tests/test_concurrency.py` is the concurrency suite: barrier-started threads over many rounds for one finish presented by many threads, several people signing in at once, the session index, Shared Signals ordering, and the demo with several browsers.

`python3 scripts/live_iya_sts.py` is the live half. It copies this checkout to a scratch build context, generates the client key and runs the install script there (which writes the `tlsCa` chain), then builds this demo image from it, checks the image carries the chain and no key, starts the demo with no CA mount and `TLS_CA_REFRESH=0`, signs in, and requires a credential-change event and a session-revoked event on `GET /live-status`. The second event ends the local session. When `IYA_STS_URL` is unset it starts the latest main branch of iya-sts in memory mode, with persistence and clustering off. It uses the host's Python and Docker and does not import this library. It binds two high ports and never binds 3000, 8081, or 18481–18495. `--pep` (or `LIVE_PEP=1`) also checks the embedded PEP in central mode and then local mode, including `/attribute-protected`. `--ui` (or `LIVE_UI=1`) drives that through headless Chromium. The nightly workflow runs the unit suite and this script once every 24 hours, without `--pep`.

A pull request merged into `main` publishes the package to PyPI after the test workflow succeeds on that commit. A direct push does not. There is no API token: PyPI Trusted Publishing trades the workflow's GitHub OIDC token for a short-lived upload token, from the `pypi` environment, and PyPI holds the publisher for this repository and `publish.yml`. A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published.

## Signature and encryption algorithms

What this library verifies, what it signs, and what it encrypts or decrypts is in [Signature and encryption algorithms](docs/algorithms.md).

## Thread safety

- **One `GnapClient` is shared by every request thread.** `request_grant`, `finish_redirect`, `finish_push`, `call`, `rotate`, `revoke`, `decide` and `decide_grant` may be called from any number of threads at once. The grants in progress and the finishes already used are under one lock: a finish is matched, its grant claimed and the finish recorded in one step, so of several threads presenting one finish exactly one continues the grant. Discovery and the ID token issuer's keys are fetched once for concurrent callers.
- **A 401 from the transmitter is reported.** `SignalsReceiver(..., on_unauthorized=callback)` calls `callback({"status": 401, "method", "url", "authorization"})` whenever the transmitter answers 401 (the token is unknown, revoked or expired, or its grant was finalized), with the `Authorization` header that was sent. The application drops that credential, so the next call's `headers` function gets a new one; the poll that failed raises `GnapError` with `context == {"status": 401}`, and the next poll waits the ordinary interval instead of the back-off. The demo's `drop_application_grant` drops its client-only grant only when it is still the one whose token was refused.
- **One `SignalsReceiver` is shared too.** `track` and `untrack` may be called from request threads while the poll thread ends sessions; the index change and the Add or Remove Subject call are one step, so the transmitter's last word on a person matches whether they are signed in.
- **A replacement session index must be thread-safe.** It is called from request threads and the poll thread at once, and must make each method atomic, as `MemorySessionIndex` does.
- **The session index is sealed and keyed by HMAC.** `MemorySessionIndex` encrypts each session with AES-256-GCM under a random in-memory key, keys it and its person, email and provider-session indexes by HMAC, checks an absolute lifetime (30 days; the idle timeout is off by default, so a revocation always finds the session) at read, and writes by compare-and-set. Give it `store=` and `cache_key_provider=` to share it between processes, so a Shared Signals event received by one ends the sessions in all.
- **One rotation per token.** Concurrent `rotate` and `ensure_fresh` calls for one grant send one rotation and share its result. [Client state](docs/session-state.md) lists every option and default.
- **A grant belongs to the person it was issued for.** The demo keeps each browser's grant under its own cookie (`gnap_caep_risc_python_sid`, and `gnap_caep_risc_python_pending` while a sign-in is in flight: names of this repository's own, because browsers do not separate cookies by port and another demo on the same host would otherwise overwrite them), and polls the Shared Signals stream with the application's own client-only grant (`request_grant(subject=False, interact=False)`), never a person's; the install script marks the application `gnapSkipInteraction` so iya-sts issues it.

## The iya-sts trust chain (`tlsCa`)

`tlsCa` in `demo/gnap.json` names the iya-sts TLS listener CA trust chain the library trusts. The default is `generated/idp-ca.pem`, relative to `demo/`. The value may also be `file:<path>`, `env:<NAME>`, or the PEM itself. The library adds every certificate in it to the default trust store.

`scripts/configure_iya_sts.py`, the install script, writes that file. It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image. Rebuild the image after running the install script against a different iya-sts. `.dockerignore` admits only that file from `demo/generated`. The client key and certificate stay out of the image; compose mounts `demo/generated` for them. A build with no chain file yet (a fresh clone, CI) still succeeds; the image then has no `tlsCa` file.

The mechanism is `COPY demo demo` plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, BuildKit fails on the missing `demo/generated` and the classic builder fails with "no source files were specified". A directory COPY of `demo/` (which always exists) succeeds in both.

The container entrypoint also refreshes the file from the authorization server at start, because a development iya-sts makes a new CA when it restarts. A failed refresh keeps the file from the build. `TLS_CA_REFRESH=0` turns the refresh off. `python scripts/trust_chain.py --config demo/gnap.json` refreshes it by hand.

## Three calls

```python
from gnap_caep_risc import GnapClient

gnap = GnapClient.from_file("gnap.json")
started = gnap.request_grant()
done = gnap.finish_redirect(query, [started.pending.id])
```

`request_grant` returns a redirect and a pending grant. `finish_redirect` checks the interaction hash against grants this process started, then continues the grant with the key proof. Pass the pending ids this browser was given as `allowed_ids`. A pending id is a random 32-byte value of its own, safe to keep in a cookie or a URL; the interaction nonce stays inside the client.

`resolve_config` and `read_config_file` load the same document without starting a grant.

## Signals

`signals` omitted or `true` keeps CAEP and RISC on. The resolved configuration omits the key, fills `ssf` from `ssf.transmitter` or `transmitterIssuer`, and asks for `ssf.read` and `ssf.manage` when `access` does not say otherwise.

`signals: false` does not start the Shared Signals receiver, does not require transmitter metadata, and drops `ssf.read` and `ssf.manage` from the GNAP access. The resolved configuration includes `signals: false`. If those two rights were the only ones, configuration fails and asks for another right the authorization server grants. Any other value fails with `signals must be true or false`.

`ssf.pollIntervalMs` is the poll interval in milliseconds.

`ssf.addSubjects` omitted or `true` adds each signed-in person to the stream and removes them after their last sign-out. `false` turns that off. Any other value fails with `ssf.addSubjects must be true or false`. The flag is not stored inside the `ssf` object.

## Credentials

Every credential the library, its demo and its embedded PEP hold, who makes each one, and what it proves. No value of any of them is in this repository, in the demo image, or in a log line. The demo keeps its key material in `demo/generated/`, which `.gitignore` and `.dockerignore` keep out (only the public `tlsCa` chain enters the image).

### The application's own credentials

| Credential | Type | Made or issued by | Where it lives | Used for | How iya-sts knows it | Rotation |
|---|---|---|---|---|---|---|
| **Client instance key** and its certificate | EC P-256 (ES256) in the demo; the library also loads RSA (2048 bits or more), P-384, P-521, secp256k1, Ed25519, Ed448, ML-DSA, SLH-DSA and composite keys (see [Signed by the library](docs/algorithms.md#signed-by-the-library)) | Development: `gnap-caep-risc generate-key` (a self-signed certificate). Product, with `keyProof` `mtls` and PKI trust: the realm's TLS client Issuing CA, through `POST /admin-api/applications/issue-tls-client-certificate`, which the install script calls | `privateKey` and `certificate` (`file:`, `env:` or inline PEM; `privateKey` may also be a private JWK), with `keyAlg` to choose an RSA algorithm: the demo's are `file:generated/client.key` and `file:generated/client.crt`. An issued key is written mode 0600 | Proves every GNAP request: `keyProof` `mtls`, `httpsig` or `jwsd`. Every access token is bound to it; a bearer token is refused | The application entry's `gnapKey`, written when the install script registers the application | Re-registering an existing application leaves `gnapKey` as it is. Under PKI trust, remove the certificate file and run the install script: it has a new one issued and sets `gnapKey`. It also replaces a self-signed certificate |
| **GNAP access token** | Key-bound token | iya-sts, at the end of a grant | In process memory only | The grant's access rights, sent with the key proof | It issued it | `ensure_fresh` rotates it through the management URI |
| **Continuation access token** | Key-bound token | iya-sts, with the grant | Memory only | Continuing the grant, and revoking it | It issued it | Per grant |
| **The token for Shared Signals calls** | The application's own client-only grant's access token (the demo's `application_grant()`), never a person's | iya-sts, without interaction, to an application marked `gnapSkipInteraction` | Memory only | Stream discovery, creation, update, polls and verification | The `ssf.read` / `ssf.manage` rights on that token | A new grant shortly before it expires, and at once when the transmitter answers 401 (the receiver's `on_unauthorized` drops it) |
| **The test user's password** (demo only) | Password | iya-sts generates it, or you give `GNAP_DEMO_USER_PASSWORD` | `demo/generated/<user>.password`, created 0600, only when iya-sts generated it; only the path is printed | Signing in as `gnap-caep-risc-python-demo-user` | The directory | Set `GNAP_DEMO_USER_PASSWORD` and run the install script again |

### The embedded PEP's credentials

The PEP is a principal of its own: the service account `pep-gnap-caep-risc-python-demo` (`--pep-name`), created with no password (`credential: none`) and put in the `remote-peps` group. The wiring is always part of this library. The engine is the [`iya-pep`](https://github.com/rcbj/iya-pep-python) package, not a copy in this tree. It is optional, the `pep` extra: `pip install "gnap-caep-risc[pep]"` installs an `iya-pep` release from PyPI, and `-r requirements-pep.txt` pins the one this library is tested with (`iya-pep==0.1.0`). Without it the library works, and a `pep` section is refused at load with how to install it.

| Credential | Type | Made or issued by | Where it lives | Used for | How iya-sts knows it | Rotation |
|---|---|---|---|---|---|---|
| **PEP key** | EC P-256 (RSA of 2048 bits or more is accepted) | The install script, with `openssl`, or you. Only the certificate request is sent | `pep.assertionKey`, relative to the configuration's directory. The demo's is `generated/pep-key.pem`, created 0600, never printed, never in the image | Signs the PEP's assertion and the DPoP proof of every PEP call | `POST /admin-api/xacml/issue-pep-credential` certifies the request and binds the PEP to the application | Remove the key file and run the install script with `--pep` |
| **The PEP's access tokens** | DPoP-bound | The realm's token endpoint | Memory only | Registration, policy pulls, PIP, audit and, in `central` mode, evaluation | It issued them | Automatic |

**The library refuses a PEP key that is the client instance key** (same JWK thumbprint): `pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own`. See [docs/remote-pep.md](docs/remote-pep.md#credentials).

### Install-time only

| Credential | Where | Used for |
|---|---|---|
| `ADMIN_API_CLIENT_SECRET` (or `STS_ADMIN_API_CLIENT_SECRET`) | The environment of `scripts/configure_iya_sts.py` only; never stored or printed. The live script passes it as `-e NAME` | Minting the admin API token. Defining the custom attribute `attr1` mints a second token with `admin:read admin:security` for that one call |
| `GNAP_DEMO_USER_PASSWORD` | Environment, optional | The test user's password |

The running demo needs neither.

### Trust material

- **`tlsCa`** (demo: `generated/idp-ca.pem`) is the iya-sts TLS listener's CA trust chain, public material. The install script writes it on every run and prints the anchor's SHA-256. The library verifies the grant endpoint, discovery and the Shared Signals transmitter with it. The embedded PEP uses it too when the value is a PEM and `pep.tlsCa` is omitted.
- **What iya-sts verifies:** the client instance key's proof against `gnapKey`, and the PEP's assertion against the key `issue-pep-credential` registered.
- **What the library verifies:** the ID token assertion against `idTokenIssuer`'s JWKS, and each Security Event Token against the transmitter's JWKS.

### Development and product iya-sts

- **GNAP mTLS trust**, `gnap.mtlsTrust`: `auto` is `pinned` in development and `pki` in product.
  - **`pinned`**: iya-sts accepts the exact certificate registered in `gnapKey`, so a self-signed client certificate works.
  - **`pki`**: a self-signed certificate is refused. The certificate must chain to the realm's client truststore and be bound to the application.
  - **The install script**, with `keyProof` `mtls` under `pki` (or `auto` when `GET /mode` reports `product`), calls `issue-tls-client-certificate` for an `ec-p256` key labelled `gnap demo client`. It decrypts the one-time key with `openssl` into `privateKey` (mode 0600), writes the certificate and chain, and registers `gnapKey`. A certificate that is already not self-signed is kept. Development `auto` does not take this path.
  - **`httpsig` and `jwsd`** register a public JWK, and `gnap.mtlsTrust` does not apply to them.
- **The listener CA:** a development iya-sts makes a new listener CA when it restarts. Run the install script again and rebuild the demo image, or let the start-time refresh fetch it (`TLS_CA_REFRESH`, on by default).
- **The PEP key** is certified by `issue-pep-credential` the same way in both modes.

## Embedded PEP

Ask iya-sts whether a signed-in person may act on a resource. **[docs/remote-pep.md](docs/remote-pep.md)** is the full guide: setup, `central` or `local`, every configuration member, obligations, policy-change events and troubleshooting. [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206).

```json
"pep": { "name": "pep-orders", "mode": "local", "assertionKey": "pep-key.pem" }
```

```python
from gnap_caep_risc.pep import decision_http_status, make_access

decision = gnap.decide_grant(grant, make_access("read", "order", order_id))
status = decision_http_status(decision)  # 200 for a permit, 403 for anything else
```

The section is off unless present. A section that names no `mode` is `local`. `pdpUrl` defaults to the grant endpoint's realm, not `idTokenIssuer`. The PEP's key must be its own. Every PEP failure is a 403. The Shared Signals receiver reports stream state (`requested`, `excluded`, `down`), adds and removes signed-in subjects, and adds the application itself as an opaque subject. The demo protects `GET /attribute-protected` (`attr1` equals `abc123`) and `GET /orders/42` (a non-empty `acr`). The catalogue row is `subject.acr` → `urn:example:acr`.

`tests/authzen_cases.json` is the AuthZEN table. The unit suite runs it in `local` mode against a stub. `python3 scripts/live_iya_sts.py --pep` checks the demo pages in `central` and then `local`, and that a policy change arrives by event.

## Demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

```bash
docker compose up --build
```

`PORT` defaults to 3000 and is the bind port. Loopback finish and display URLs follow `PORT`. Any other host is left as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. `GET /healthz` returns `ok`. The home page has a sign-in control; `/login` starts a grant, `/callback` finishes it, and `POST /logout` signs out. `GET /live-status` is JSON: `signedIn`, `subject`, the receiver state, and the Shared Signals events this process has accepted (`type` and `jti` only). It does not include tokens. Do not bind port 3000 or 8081 while something else is already using them.

The shipped `demo/gnap.json` leaves `signals` on by omitting the key. Key material is `file:` or `env:` and is not in the tree. Generate a key inside the demo image, then register the application:

```bash
docker compose build
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  gnap-caep-risc-python-demo \
  gnap-caep-risc generate-key --config demo/gnap.json
ADMIN_API_CLIENT_SECRET=… python scripts/configure_iya_sts.py --config demo/gnap.json
docker compose build
```

The second build bakes in the trust chain the install script saved.

### The demo with its embedded PEP

```bash
ADMIN_API_CLIENT_SECRET=… python scripts/configure_iya_sts.py --config demo/gnap.json --pep central   # or --pep (local)
```

`--pep` (local when the mode is left out; `--pep-name` defaults to `pep-gnap-caep-risc-python-demo`) creates the PEP service account, a P-256 key at `demo/generated/pep-key.pem` (mode 0600), the catalogue row `subject.acr`, and the application's own policy. `GET /attribute-protected` is 200 when `attr1` is `abc123`. `GET /orders/42` is 200 when `acr` is present. `POST /orders/42` is 403. The signed-in page shows the username, not `sub` alone. See [docs/remote-pep.md](docs/remote-pep.md).

In product mode iya-sts's `transactions.enforce` is `on`, and an operation the management API marks with a transaction (`roles/add-member`, `users/set-password`) is refused without an `Iya-Transaction-ID`. The install script reads the `GET /admin-api` index once and, before each call to a marked operation, creates a new identifier with `POST /admin-api/transactions` (`{"operation": "<operationId>", "type": "api"}`) using the same access token, and sends it on that one call. It never prints the identifier or its status handle. When this iya-sts gives none (an older one answers 403 `transaction_forbidden`), the call goes without it, which a realm whose `transactions.enforce` is `warn` or `off` accepts; if the call is then refused with `transaction_required`, the script stops and says to run an iya-sts that includes rcbj/iya-sts#2761 or to set the realm's `transactions.enforce` to `warn`.

The install script creates the test user `gnap-caep-risc-python-demo-user`. Its password is `$GNAP_DEMO_USER_PASSWORD`, or iya-sts generates one; the script writes a generated password to `demo/generated/gnap-caep-risc-python-demo-user.password` (mode 0600) and prints only that path, never the password.

`--dry-run` prints each call's method, path, and reason, and sends nothing. It does not read the client key, and it does not print request bodies. When the `gnap-demo` container is running, its `PORT` wins over the shell `PORT`.

## License

MIT. Copyright (c) 2026 Iya CyberSecurity Solutions, LLC.
