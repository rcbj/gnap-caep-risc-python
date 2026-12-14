---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Signature algorithms

### Verified

`src/gnap_caep_risc/sigalgs.py` verifies every signature iya-sts can put on what this library receives: the Security Event Tokens of the Shared Signals stream (`SignalsReceiver`) and the `id_token` assertion in a GNAP subject. Both go through `verify_compact_jws` (`src/gnap_caep_risc/ssf/jws.py`), which accepts exactly the algorithms in `SUPPORTED_JWS_ALGS`:

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSA PKCS#1 v1.5, SHA-256 | SETs, ID token assertion | RSA key of 2048 bits or more |
| `RS384` | RSA PKCS#1 v1.5, SHA-384 | SETs, ID token assertion | RSA key of 2048 bits or more |
| `RS512` | RSA PKCS#1 v1.5, SHA-512 | SETs, ID token assertion | RSA key of 2048 bits or more |
| `PS256` | RSA-PSS, SHA-256 | SETs, ID token assertion | RSA key of 2048 bits or more; salt = hash length |
| `PS384` | RSA-PSS, SHA-384 | SETs, ID token assertion | RSA key of 2048 bits or more; salt = hash length |
| `PS512` | RSA-PSS, SHA-512 | SETs, ID token assertion | RSA key of 2048 bits or more; salt = hash length |
| `ES256` | ECDSA P-256, SHA-256 | SETs, ID token assertion | `EC` key, `crv` `P-256`; signature `r \|\| s` |
| `ES384` | ECDSA P-384, SHA-384 | SETs, ID token assertion | `EC` key, `crv` `P-384`; signature `r \|\| s` |
| `ES512` | ECDSA P-521, SHA-512 | SETs, ID token assertion | `EC` key, `crv` `P-521`; signature `r \|\| s` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | SETs, ID token assertion | `EC` key, `crv` `secp256k1`; signature `r \|\| s` |
| `EdDSA` | EdDSA (RFC 8037), Ed25519 and Ed448 | SETs, ID token assertion | `OKP` key; the key's `crv` decides, `Ed25519` or `Ed448` |
| `Ed25519` | EdDSA Ed25519 (RFC 9864) | SETs, ID token assertion | `OKP` key with `crv` `Ed25519` only |
| `ML-DSA-44` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | `AKP` key (RFC 9964) whose `alg` is `ML-DSA-44`; registered in RFC 9964 |
| `ML-DSA-65` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `ML-DSA-65`; registered in RFC 9964 |
| `ML-DSA-87` | ML-DSA (FIPS 204), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `ML-DSA-87`; registered in RFC 9964 |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `SLH-DSA-SHA2-128s`; JOSE post-quantum draft name |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205), pure, empty context | SETs, ID token assertion | `AKP` key whose `alg` is `SLH-DSA-SHAKE-128s`; JOSE post-quantum draft name |
| `ML-DSA-44-ES256` | Composite ML-DSA-44 + ECDSA P-256 | SETs, ID token assertion | `AKP` key; draft-ietf-jose-pq-composite-sigs -03 and -07 name |
| `ML-DSA-65-ES256` | Composite ML-DSA-65 + ECDSA P-256 | SETs, ID token assertion | `AKP` key; -03 and -07 name |
| `ML-DSA-65-ES384` | Composite ML-DSA-65 + ECDSA P-384 | SETs, ID token assertion | `AKP` key; -07 name |
| `ML-DSA-87-ES384` | Composite ML-DSA-87 + ECDSA P-384 | SETs, ID token assertion | `AKP` key; -03 and -07 name |
| `ML-DSA-44-Ed25519` | Composite ML-DSA-44 + Ed25519 | SETs, ID token assertion | `AKP` key; -03 and -07 name |
| `ML-DSA-65-Ed25519` | Composite ML-DSA-65 + Ed25519 | SETs, ID token assertion | `AKP` key; -03 name (dropped in -07) |
| `ML-DSA-87-Ed448` | Composite ML-DSA-87 + Ed448 | SETs, ID token assertion | `AKP` key; -03 name (dropped in -07) |

- **Composites** (draft-ietf-jose-pq-composite-sigs): both halves must verify, over `M' = Prefix || Label || 0x00 || PH(M)`. The ECDSA composites read both drafts' encodings: -07's `0x04 || x || y` key and DER signature, and -03's `x || y` key and `r || s` signature. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. Only `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered JOSE names (RFC 9964); the SLH-DSA and composite names are draft names.
- **Keys:** chosen by the header's `kid`; with no `kid`, every published key that fits is tried. A key must fit the algorithm: its `kty`, an `EC` key's `crv`, an `OKP` key's `crv`, an `AKP` key's `alg`, and a key's own `alg` and `use`, when present, must agree. RSA keys under 2048 bits, or with an even exponent or one below 3, are refused. The SET receiver fetches the JWKS once more when no key fits or none verifies.
- **Refused:** `none`, `HS256`/`HS384`/`HS512` and every other name not in the table, and a header with `crit`.
- **Runtime:** RSA, ECDSA, EdDSA and ML-DSA are the [`cryptography`](https://pypi.org/project/cryptography/) package's (50 or later, Apache-2.0 or BSD-3-Clause; it has ML-DSA with a context string, which the composites need, and ML-DSA keys from their seed, which signing needs). SLH-DSA, for verifying and for signing, is [`pqcrypto`](https://pypi.org/project/pqcrypto/) 1.0.0 or later (Apache-2.0), because `cryptography` has no SLH-DSA. Python 3.11 or later; the test image is `python:3.15-slim`.
- **Interop:** `tests/test_signature_algorithms.py` runs every vector in `tests/fixtures/sig-interop` (made by iya-sts's own signer) through `verify_compact_jws`: every valid one verifies, every invalid one is refused, and `test_every_listed_algorithm_has_a_passing_case` fails if an algorithm in `SUPPORTED_JWS_ALGS` has no passing vector.

### Signed by the library

The library signs with one key, the client instance key (`privateKey`, with `certificate` for `mtls`), loaded by `load_client_key` in `src/gnap_caep_risc/keys.py` through `src/gnap_caep_risc/signer.py`. The algorithm follows from the key; `keyAlg` chooses another one the same key can sign (only RSA has a choice), and is refused when it does not fit the key. `sign_raw` makes every signature.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| GNAP key proof `httpsig`: HTTP Message Signatures (RFC 9421) on every grant, continue, rotate, revoke and resource call (`httpsig.sign_request`) | `RS256`, `RS384`, `RS512` (RSASSA-PKCS1-v1_5), `PS256`, `PS384`, `PS512` (RSASSA-PSS, MGF1 with the same hash, salt = hash length), `ES256`, `ES384`, `ES512`, `ES256K` (ECDSA, raw `r \|\| s`), `EdDSA` (Ed25519 or Ed448, the key's curve decides), `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (FIPS 204, pure, empty context), `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` (FIPS 205, pure, empty context), `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519` (draft-ietf-jose-pq-composite-sigs-07; the ECDSA half is DER and the public key carries a `0x04` point), `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` (-03 names). The JWS names are used under RFC 9421 §3.3.7; no `alg` signature parameter is sent (GNAP forbids it): the algorithm is the one in the key registered by value (`key.jwk.alg`). **Post-quantum key proofs are pending rcbj/iya-sts#2709**: iya-sts refuses every ML-DSA, SLH-DSA and composite GNAP key proof until that is fixed, so use a classical key against iya-sts today | `ES256` with the generated P-256 key | RSA of at least 2048 bits (smaller is refused; iya-sts product wants 3072) → `RS256`; EC by the curve's OID: P-256 → `ES256`, P-384 → `ES384`, P-521 → `ES512`, secp256k1 → `ES256K` (JWK `crv` `secp256k1`; a product-mode iya-sts accepts it only when the realm lists ES256K); brainpool and every other curve are refused; Ed25519 / Ed448 → `EdDSA`; X25519 and X448 are refused (key agreement only); ML-DSA PKCS#8 (seed-only or seed-and-expanded, RFC 9881) or AKP JWK with `priv` the 32-octet seed; SLH-DSA PKCS#8 (RFC 9909) or AKP JWK with `priv` the 64-octet FIPS 205 private key; composites as an AKP JWK whose `priv` is the ML-DSA seed followed by the traditional private key (RFC 5915 `ECPrivateKey` for -07 ECDSA, the bare scalar for a -03 key, raw RFC 8032 keys for EdDSA) or an RFC 10073 PKCS#8 | `keyProof` `httpsig` (the default when no `certificate` is given); `privateKey` as a PKCS#8 PEM (`file:`, `env:`, inline) or a private JWK (a JSON object, inline JSON, or a file holding it); `keyAlg` for `RS384`/`RS512`/`PS256`/`PS384`/`PS512` on an RSA key. Label `sig1`; covered components `"@method"`, `"@target-uri"`, then `"content-digest"` when the request has a body (RFC 9530 `sha-256`), then `"authorization"` when a token is sent; parameters `created`, `nonce` (16 random bytes), `keyid` (the key's RFC 7638 thumbprint; for AKP over `alg`, `kty`, `pub`) and `tag="gnap"` |
| GNAP key proof `jwsd`: detached JWS (RFC 9635 §7.3.3) in the `Detached-JWS` header (`jwsd.detached_jws`) | Same as `httpsig`, with the same pending rcbj/iya-sts#2709 for the post-quantum ones | As for `httpsig` | As for `httpsig` | `keyProof` `jwsd`, `keyAlg` as above. Protected header `typ` `gnap-binding-jwsd`, `alg`, `kid`, `htm`, `uri`, `created`, and `ath` (base64url SHA-256 of the access token) when a token is sent; the payload is base64url(SHA-256(body)), empty when there is no body |
| GNAP key proof `mtls`: the TLS client certificate (RFC 9635 §7.3.2) | Whatever the TLS stack (Python's `ssl`, OpenSSL) negotiates for the key in the handshake; the library signs nothing itself | — | The certificate's key (EC P-256 from `gnap-caep-risc generate-key`, or a certificate the realm issued). An SLH-DSA or composite key cannot be paired with a certificate | `keyProof` `mtls`, or a `certificate` with no `keyProof`. The key is identified by `x5t#S256` (SHA-256 of the certificate DER) |
| Self-signed client certificate made by `gnap-caep-risc generate-key` (`x509gen.create_self_signed_key_pair`) | ECDSA with SHA-256 (`ecdsa-with-SHA256`) | — | A new EC P-256 key; key usage `digitalSignature` only | CLI only |

A post-quantum key can be made with OpenSSL 3.5 (`openssl genpkey -algorithm ML-DSA-65 -out client.key`, or `SLH-DSA-SHA2-128s`) or with `gnap_caep_risc.signer.generate_signer(alg)`, whose `private_jwk()` and `signer.private_pem()` export it. `tests/test_outbound_signing.py` signs an `httpsig` and a `jwsd` request with every algorithm above and verifies each with the library's own verifier; it also fails if an offered algorithm has no signing case. Run with `OUTBOUND_ARTIFACTS=<dir>` it writes each request in the input format of iya-sts's harness (`sig-interop-vectors/outbound/tools/sts-verify.mjs`): every classical one is accepted by iya-sts (ES256K in development; product only when the realm lists it), and every post-quantum one is marked as the known defect rcbj/iya-sts#2709.

The attached JWS form `jws` is not offered: `keyProof` must be `mtls`, `httpsig` or `jwsd`. The library makes no DPoP proofs, client assertions or request objects. The optional embedded PEP (`pep` section, the `iya-pep` package) signs its own assertion and DPoP proofs with `pep.assertionKey`; that signing is `iya-pep`'s, not this library's, and the library only checks that the PEP key is not the client instance key. That check needs `iya_pep.jwk_thumbprint` to read the client key: iya-pep 0.1.0 computes no thumbprint for an AKP key, so a post-quantum client key together with a `pep` section is refused (fail closed) until iya-pep does.

## Encryption algorithms

This library performs no encryption or decryption. GNAP responses, ID token assertions and Security Event Tokens are signed JWTs only; a JWE is not accepted. TLS (including the `mtls` handshake) is the platform's: Python's `ssl` module over OpenSSL.

**Other cryptography:** RFC 7638 JWK thumbprints (SHA-256) as the key's `kid` and `keyid`; `x5t#S256` certificate thumbprints; the RFC 9635 §4.2.3 interaction hash (SHA-256 over the client nonce, server nonce, `interact_ref` and grant endpoint, compared in constant time); RFC 9530 `Content-Digest` `sha-256`; the `jwsd` `ath` (SHA-256 of the access token); client nonces from `os.urandom` (24 bytes for the interaction, 16 for `httpsig`).
