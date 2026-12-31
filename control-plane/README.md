# M2PQC Control Plane

Private-cloud/on-premises implementation of M2PQC’s provenance-bound signing, certificate lifecycle, independent verification, witnessed audit, and transparency services.

## Current status

**Local release candidate: authenticated hybrid-token HTTP lifecycle implemented and tested locally. Not deployed and not live-production approved. No production environment gate has passed.**

Production mode fails closed unless signed policy, OIDC/workload authentication, PKCS#11, current PostgreSQL migrations, digest-pinned OCI resolution, an independently deployed mTLS verifier, versioned S3 Object Lock evidence, pinned issuing authorities, explicit receipt/transparency keys, and at least two remote witnesses are configured. These are tested integration boundaries, not evidence that real infrastructure has passed qualification.

Development uses software Ed25519 keys and static identities. It is neither PQC nor HSM-equivalent. X.509 currently implements only explicitly selected Ed25519, RSA-SHA256, and ECDSA-SHA256 profiles; it does not claim ML-DSA/SLH-DSA certificate support.

An authenticated HTTP service now issues versioned `m2pqc1` hybrid tokens and persists their complete lifecycle. Ed25519 **and** ML-DSA-65 are mandatory. Verification is consuming and single-use, revocation is tenant-scoped and version-checked, and only token digests/metadata—not bearer tokens—are stored. The persistent local SoftHSM vault retains non-exportable Ed25519/AES-256 objects and an AES-GCM-wrapped ML-DSA seed. SoftHSM remains software, ML-DSA signing unwraps the seed in memory, automatic rotation is absent, and neither hardware-sealed PQC custody nor production approval is claimed.

## Implemented components

- `http_api.py` — authenticated signing, certificate and PQC-token HTTP APIs, sanitized health checks, redacted security outcomes, and production/development startup separation.
- `auth.py` — bounded OIDC JWT validation, HTTPS JWKS rotation, server-owned principal/role/scope bindings, and mandatory mTLS confirmation for bound workloads.
- `service.py` — exact-request signing, dual control, HSM signing, remote output verification, signed receipts, and witnessed evidence.
- `certificate_service.py` / `x509_ops.py` — proof-of-possession enrollment, namespace policy, human approval, HSM-signed TBS/CRL data, independent output checks, new-key renewal, chain delivery, and numbered cumulative CRLs.
- `repository.py` / `postgres.py` / `token_repository.py` — tenant-scoped relational transactions, idempotency, optimistic versions, outbox/audit queues, certificate state, atomic token consumption/revocation, and atomic CRL sequence reservation.
- `token_service.py` — server-bound token claims, authenticated issue/verify/introspect/revoke operations, consuming verification, fail-closed replay handling, and digest-only lifecycle persistence.
- `migrations.py` and `migrations/postgresql/` — four packaged, checksummed, advisory-locked migrations with startup drift checks and no implicit production DDL.
- `outbox.py` — leased workers, competing-worker exclusion, stale-lease recovery, bounded retries, and dead events.
- `pkcs11_hsm.py` — key/mechanism allowlists, token/public-key pinning, non-exportable attribute checks, and non-retryable uncertain signing outcomes.
- `pqc_token.py` / `pqc_provider.py` — canonical five-part `m2pqc1` tokens, Ed25519 AND ML-DSA-65 verification, exact claims/context checks, strict encodings, and a bounded stdin-only Node/OpenSSL bridge.
- `softhsm_vault.py` / `pqc_token_cli.py` — non-overwriting SoftHSM initialization, non-exportable classical and AES wrapping keys, authenticated seed storage, cross-process token issuance, and public-key-only verification.
- `policy.py` — canonical signed policy bundles, pinned signer keys, distinct-signer thresholds, and generation checks before key use.
- `oci_artifacts.py` — server-pinned OCI registry/repository/digest resolution over TLS 1.3 with optional mTLS/token authentication, bounded reads, no redirects, and digest verification.
- `evidence.py` — immutable-name development storage and an S3 Object Lock adapter requiring bucket versioning, compliance retention, object versions, and content hashes.
- `remote_verifier.py` — separately deployable TLS 1.3/mTLS public-key-only verifier with independent artifact resolution and no HSM credential.
- `transparency.py` / `postgres_transparency.py` — canonical Merkle leaves, signed checkpoints, inclusion proofs, consistency proofs, and serialized PostgreSQL appends.
- `witness.py` / `remote_witness.py` — monotonic witness state, remote mTLS countersigning, consistency validation, and fork/rewrite detection.
- `deploy/kubernetes/` — 21-resource private baseline with separate API/worker/verifier/migration workloads, default-deny networking, verifier-only egress, and no public Ingress.
- `Containerfile` — multi-stage non-root runtime definition; no image has been built, signed, or qualified locally.
- `scripts/validate_release.py` — compilation, OpenAPI, tests, migration, manifest, wheel-content, and isolated-install validation.

Implemented HTTP routes:

```text
POST /v1/pqc-tokens
POST /v1/pqc-tokens/verify
POST /v1/pqc-tokens/introspect
POST /v1/pqc-tokens/{id}/revocation
POST /v1/signing-requests
GET  /v1/signing-requests/{id}
POST /v1/signing-requests/{id}/approvals
POST /v1/signing-requests/{id}/cancellation
GET  /v1/signing-requests/{id}/receipt
POST /v1/certificate-requests
GET  /v1/certificates/{id}
POST /v1/certificates/{id}/approvals
POST /v1/certificates/{id}/renewal
POST /v1/certificates/{id}/revocation
GET  /v1/certificates/{id}/bundle
GET  /v1/certificate-authorities/{id}/crl
GET  /v1/audit/events
GET  /v1/transparency/checkpoints/latest
GET  /v1/transparency/checkpoints/{id}
GET  /v1/transparency/inclusion-proofs
GET  /v1/transparency/consistency-proofs
GET  /health/live
GET  /health/ready
```

Production approvals enqueue work for the dedicated `--worker` process. Only development mode runs workers inline for acceptance tests. Revocation remains `publishing` until a verified CRL contains the exact serial and reason. Every CRL is retained under an immutable numbered reference; the latest publication pointer is relational, not an overwritten evidence object.

## Local verification

Run the complete release candidate validator:

```bash
cd control-plane
M2PQC_TEST_SOFTHSM=YES .venv/bin/python scripts/validate_release.py
```

Use the setup in the token/vault section below first. Without `M2PQC_TEST_SOFTHSM=YES`, the six real SoftHSM tests report as skips rather than passes.

Observed regression results:

- 139 tests run: 130 passed, 9 skipped. Six real SoftHSM token/vault/HTTP integration tests ran; only the nine authorized-PostgreSQL tests skipped.
- Registry, witness, and verifier HTTPS fixtures pass strict X.509 verification with matching Subject Key Identifier (SKI) and Authority Key Identifier (AKI) extensions; the former downstream `ARTIFACT_REGISTRY_UNAVAILABLE`, `WITNESS_UNAVAILABLE`, and `VERIFIER_UNAVAILABLE` fixture failures are covered by regression tests.
- The packaged `m2pqc-tls-qualify` gate passed against simulated staging registry, witness, and verifier endpoints using TLS 1.3, strict chain/hostname checks, mTLS, and safe HTTP probes. A missing-AKI server was rejected during certificate verification, and placeholder endpoints failed before network access. No live staging environment was available or validated.
- All 820 checkpoint pairs for tree sizes 1–40 passed consistency verification, plus tampering and invalid-range cases.
- OpenAPI structural checks passed for 25 paths, 25 operations, and 29 schemas.
- Four migrations passed ordering/integrity checks.
- Twenty-one Kubernetes resources passed private-deployment safety checks.
- The wheel built, installed into an isolated target, and loaded all four packaged migrations.
- Wheel: `dist/m2pqc_control_plane-0.1.0-py3-none-any.whl`.
- Final wheel size: **117,371 bytes**.
- Final wheel SHA-256: `d3330a0585065a6cadad22329e22a86743397359ec929365e624243b72a9f2b1`.

The skipped tests require an authorized PostgreSQL DSN, `M2PQC_TEST_POSTGRES_ALLOW=YES`, and psycopg. They create and drop a unique disposable schema. Skips are not passes.

## Authenticated hybrid tokens and local SoftHSM vault

The HTTP service provides authenticated issuance, consuming verification, non-consuming introspection, and versioned revocation. A separate CLI still supports reusable public-key-only verification without a PIN, vault directory, seed, or private key. **Only the HTTP verify route prevents replay; offline signature verification alone does not.**

### Format and verification policy

```text
m2pqc1.<canonical-protected-header>.<canonical-payload>.<Ed25519-signature>.<ML-DSA-65-signature>
```

The protected header fixes the `Ed25519+ML-DSA-65` algorithm, `hybrid` mode, token type, and key ID. The key ID is SHA-256-bound to both public keys. Payloads contain exactly `iss`, `sub`, `aud`, `iat`, `nbf`, `exp`, and `jti`, with a maximum 24-hour lifetime and 16 KiB token limit. Ed25519 and ML-DSA use separate domain prefixes; ML-DSA additionally uses the explicit `m2pqc.token.pqc.v1` context.

Hybrid verification is an **AND combiner**: both signatures must verify. Empty, missing, altered, classical-only, and PQC-only signatures fail. Duplicate/noncanonical JSON, noncanonical base64url, unknown algorithms/key IDs, wrong issuer/audience, excessive sizes, and invalid time windows fail closed. There is no classical fallback.

### Key custody actually implemented

- SoftHSM holds a non-exportable, sensitive Ed25519 signing key with `CKA_NEVER_EXTRACTABLE=true`.
- A separate non-exportable, sensitive 256-bit AES key wraps the random 32-byte ML-DSA-65 seed using AES-GCM, a fresh 96-bit nonce, a 128-bit tag, and authenticated data bound to the key ID and public-key document.
- The wrapped-seed state and PIN files are owner-only. Initialization never overwrites an existing vault.
- Each issuance unwraps the seed inside the local vault operation and sends it over bounded stdin to a one-operation Node/OpenSSL process. Seeds are not command-line arguments, stdout, logs, or exported public metadata. Python temporary seed buffers are zeroed after use.
- The real integration tests issue and verify in separate processes, alter wrapped ciphertext, scan every persisted vault artifact for an observed raw seed, and confirm that no key-export operation is exposed.

**Custody limit:** SoftHSM is a software token. The ML-DSA seed is plaintext in process memory during signing. This is vault-protected development key storage, not hardware-sealed PQC signing, a CMVP validation claim, or approved production key custody. Automatic rotation remains absent. Production token routes are disabled without a `tokenService` provider configuration; `softhsm-local` additionally requires the explicit `allowSoftwarePQC=true` gate, which records a software-custody decision rather than granting production approval.

### Persistent lifecycle and replay semantics

- Issuance requires `token-issuer`. The subject is always the authenticated actor and the tenant, issuer, audience, key and algorithm profile are server-controlled. A raw token is returned only once; it is never written to the database or audit payloads. Issuance deliberately has no idempotent token recovery: if a response is lost, issue a replacement.
- Verification requires `token-verifier`. It checks persisted state, validates both signatures and all claims, then atomically changes `active` to `consumed`. Exactly one concurrent request can succeed; later requests return `TOKEN_REPLAYED`.
- Revocation requires `token-revoker` and the current `If-Match` version. Verify/revoke races are serialized: a revoked token cannot subsequently be consumed, and a consumed token cannot be represented as newly revoked.
- Introspection requires an authorized token lifecycle role and never consumes the token. It reconciles `active`, `consumed`, `revoked`, `expired`, or `not-yet-valid` state after an uncertain response. The consuming verify operation commits before responding, so an uncertain retry fails closed and introspection is authoritative.
- SQLite persists development state across real process restarts. PostgreSQL migration `0004_token_lifecycle.sql` adds the production relational schema without implicit DDL. Lifecycle issue/consume/revoke events enter the existing durable audit queue in the same transaction as the state change.

### macOS setup and use

Install SoftHSM and the Python PKCS#11 driver in the project virtual environment. Build the existing toolkit with the workspace Node.js runtime so the ML-DSA bridge is available:

```bash
cd control-plane
python -m venv .venv
.venv/bin/python -m pip install -e '.[hsm,release]'
export PATH="$(cd .. && pwd)/.runtime/node-v26.15.1-darwin-arm64/bin:$PATH"
npm run build --prefix ../toolkit
```

On Apple Silicon Homebrew, SoftHSM is discovered at `/opt/homebrew/lib/softhsm/libsofthsm2.so`. On other systems set `M2PQC_SOFTHSM_LIBRARY` explicitly. `M2PQC_NODE` and `M2PQC_PQC_BRIDGE` can override the Node executable and built bridge. Node 26.15.1/OpenSSL 3.5.10 was exercised; an unsupported provider fails without algorithm substitution.

Start the authenticated HTTP service. On first development token request it creates `var/pqc-token-vault` without overwriting an existing vault; later restarts reopen it:

```bash
cd control-plane
umask 077
PYTHONPATH=src .venv/bin/python -m m2pqc --root . --port 8080
```

From another terminal, issue and consume a token. These files contain a bearer token and must remain owner-only and out of source control:

```bash
cd control-plane
umask 077
curl -sS http://127.0.0.1:8080/v1/pqc-tokens \
  -H 'Authorization: Bearer token-dev-ci' \
  -H 'Content-Type: application/json' \
  -d '{"lifetimeSeconds":300}' > issued.json
.venv/bin/python -c 'import json; print(json.dumps({"token": json.load(open("issued.json"))["token"]}))' > verify-request.json
curl -sS http://127.0.0.1:8080/v1/pqc-tokens/verify \
  -H 'Authorization: Bearer token-dev-ci' -H 'Content-Type: application/json' \
  --data @verify-request.json
# Repeating the request returns TOKEN_REPLAYED. Introspection is non-consuming:
curl -sS http://127.0.0.1:8080/v1/pqc-tokens/introspect \
  -H 'Authorization: Bearer token-dev-ci' -H 'Content-Type: application/json' \
  --data @verify-request.json
```

The default development issuer/audience are `https://m2pqc.local` and `m2pqc-applications`; override them only through `M2PQC_TOKEN_ISSUER` and `M2PQC_TOKEN_AUDIENCE`. Development identities are static and non-secret. Production uses the existing OIDC/server-owned principal and mTLS bindings, never these development tokens.

For independent CLI use, initialize a separate vault and run public-only verification:

```bash
cd control-plane
umask 077
PYTHONPATH=src .venv/bin/python -m m2pqc.pqc_token_cli init --root var/softhsm
PYTHONPATH=src .venv/bin/python -m m2pqc.pqc_token_cli issue \
  --root var/softhsm --subject service:payments \
  --issuer https://issuer.example.test --audience payments-api > token.jwt
PYTHONPATH=src .venv/bin/python -m m2pqc.pqc_token_cli verify \
  --public-key var/softhsm/public-key.json --token-file token.jwt \
  --issuer https://issuer.example.test --audience payments-api
PYTHONPATH=src .venv/bin/python -m m2pqc.pqc_token_cli status --root var/softhsm
```

`init` returns the public key and explicit custody labels, not credentials. `issue` writes only the compact token to stdout. `verify` reads the token from a file or stdin, never a command-line argument, and returns verified claims only after both signatures pass. This CLI verification is intentionally reusable and does not consume or revoke a server-side record. Re-running `init` against the same root fails rather than replacing keys.

Run the real SoftHSM integration tests:

```bash
cd control-plane
M2PQC_TEST_SOFTHSM=YES PYTHONPATH=src .venv/bin/python -m unittest tests.test_softhsm_vault tests.test_token_http_api.SoftHSMTokenHttpTests.test_real_softhsm_issue_restart_consume_and_revoke -v
```

The tests create unique temporary SoftHSM configurations and token directories. They do not use the default system SoftHSM token database.

## Development acceptance

Requires Python 3.11+, `cryptography`, and PyYAML for release validation:

```bash
cd control-plane
PYTHONPATH=src python -m unittest discover -s tests -t . -v
PYTHONPATH=src python -m m2pqc --root . --port 8080
```

The API binds to loopback by default. Non-secret development identities are `token-dev-ci`, `token-dev-approver-1`, `token-dev-approver-2`, and `token-dev-revoker`; production never accepts them. Stop the server with Ctrl+C. Tests do not require a persistent server.

Optional production integrations use the `postgres`, `hsm`, and `object-storage` Python extras. Installing an extra does not qualify its backend.

## Important remaining boundaries

- No real PostgreSQL, physical HSM, OIDC provider, trusted mTLS edge, OCI registry, S3-compatible provider, production verifier, independent organizational witness, or private Kubernetes deployment has been exercised. Real SoftHSM and software ML-DSA-65 token operations have been exercised only in the explicitly limited local token/vault slice above.
- The executable development signing and certificate profiles are Ed25519. The PKCS#11 adapter accepts reviewed numeric vendor mechanisms but does not infer or claim ML-DSA/SLH-DSA support.
- OCI and Object Lock adapters passed local fake-backend tests. Registry interoperability, IAM/workload identity, KMS, retention, provider semantics, and failure behavior require target-environment qualification.
- Provenance validation still uses the explicitly declared local in-toto-style test envelope. Real CI/provenance formats and verifier versions need interoperability qualification.
- The verifier is separately deployable and has no HSM credential in the baseline. Independent administration, artifact access, deployment, and organizational isolation remain environment gates.
- ACME, cert-manager, OCSP, public CA trust, and ML-DSA X.509 profiles are not implemented. Certificate support is limited to the explicit API/lifecycle and classical algorithms listed above.
- Routine CRL scheduling, HA/DR, load/soak/chaos, external cryptographic review, penetration testing, backup/restore, and operational drills require environment evidence.
- The trusted edge must strip client-supplied identity headers and provide mTLS verification, rate limits, and request controls. The application must not be directly reachable by untrusted clients.
- Signed images, complete SBOMs, dependency vulnerability disposition, build provenance, and admission enforcement are not generated by local validation.
- Local files and development witnesses are not immutable or organizationally independent production trust anchors.

## Deployment and qualification

- `deploy/kubernetes/README.md` — required private overlay, secrets, trusted-edge, OCI/Object Lock, verifier, migration, and release steps.
- `QUALIFICATION_RUNBOOK.md` — private-environment procedure, evidence register, rollback triggers, and go/no-go review.
- `PRODUCTION_GATES.md` — measurable security, interoperability, resilience, recovery, and operational criteria.
- `ARCHITECTURE.md` — trust boundaries, key hierarchy, workflows, transparency, and failure behavior.
- `THREAT_MODEL.md` — threat scenarios, negative cases, compromise handling, and residual risks.
- `openapi.yaml` — API contract; local structural validation is not interoperability or production evidence.

## Fixed architectural decisions

1. Private cloud/on-premises first.
2. Offline root CA and non-exportable HSM-backed operational keys.
3. Dual control for signing, certificate issuance, and policy promotion.
4. No silent classical fallback, online root-key API, software-key production profile, or automatic retry after uncertain HSM signing.
5. Independent verification and witnessed evidence before completed signing or certificate issuance.
6. Immutable artifact references and evidence objects; no production local-filesystem fallback.

The next valid step is execution of `QUALIFICATION_RUNBOOK.md` in an authorized private environment—not a production-readiness claim based on local tests.
