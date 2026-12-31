# M2PQC Private-Environment Qualification Runbook

**Status:** executable qualification procedure and evidence template; not a deployment result.  
**Current decision:** **NO-GO for production.** No production gate has passed.  
**Initial scope:** one HSM-backed signing profile, one CI system, one OCI artifact repository, one production verifier family, one explicitly supported private certificate profile, PostgreSQL, S3 Object Lock evidence, production identity, and independently operated transparency witnesses.  
**Excluded until separately implemented and qualified:** ACME, cert-manager, OCSP, public CA trust/deployment, ML-DSA/SLH-DSA X.509, and any algorithm or relying party outside the approved profile matrix.

This runbook implements the acceptance criteria in `PRODUCTION_GATES.md`. It does not replace them, authorize an environment, or prove that the local release candidate is production ready.

## 1. Non-negotiable rules

1. Run only in the owner’s authorized private cloud or on-premises environment.
2. Begin in an isolated non-production trust domain with non-production HSM partitions and artifacts.
3. Never copy development software keys into the qualification or production environment.
4. Generate operational keys inside the selected HSM as non-exportable objects under dual control.
5. Keep artifact-signing, receipt-signing, transparency-signing, service-identity, and CA keys separate.
6. Do not enable a cryptographic profile until its HSM mechanism, provider, encoding, CI adapter, and actual verifier all pass.
7. Never retry an uncertain HSM operation automatically. Reconcile HSM and application evidence first.
8. Never lower a witness threshold, enable classical fallback, or bypass verification to restore availability.
9. Preserve conflicting checkpoints, failed evidence, and audit records. Do not “fix” a fork by deleting one side.
10. Do not expose the loopback-only development HTTP server as a production service.
11. Do not mark a gate passed from design documents, structural tests, screenshots, or performance numbers alone.
12. Any security fail-open, cross-tenant result, unauthorized key use, or unaccounted HSM operation stops the exercise.

## 2. Qualification record

Create one immutable record per candidate release. Complete every field before execution; use `UNKNOWN` rather than guessing.

```text
Qualification ID:
Release/source revision:
Signed image digest(s):
SBOM and build-provenance references:
Environment and region/failure domains:
Change/incident references:
Start/end timestamps and timezone:
Executive sponsor:
Security approver:
Platform owner:
Database owner:
HSM/security officers (two distinct people):
Identity owner:
Witness operators and administrative domains:
CI/artifact/provenance owners:
OCI registry/repository and immutable-digest policy:
Object Lock provider/bucket/prefix, retention, IAM and KMS owners:
Independent verifier owner and deployed service/version:
Certificate profile, issuing authorities, trust domain and CP/CPS owners:
Revocation publishers, serving paths and freshness targets:
On-call and incident commander:
Approved tenant/project/repository cohort:
Artifact format and size classes:
Algorithm profile and standardized encoding:
HSM vendor/model/firmware/provider/mechanism versions:
PostgreSQL version/topology/pooler/backup versions:
OIDC issuer and workload-identity/mTLS authorities:
Kubernetes/private-platform and network-policy versions:
Policy bundle and cryptographic-profile hashes:
Witness threshold and witness public-key identities:
Approved SLO, forecast peak, RTO, and RPO:
Rollback owner and triggers:
Residual risks, owners, and expiry:
```

Attach a RACI, asset inventory, network diagram, data-flow diagram, trust-boundary review, and authorization matrix. Every key, database, queue, witness, verifier, runbook, and alert needs an accountable owner.

**Exit:** G01 evidence is complete; all required fields are known or explicitly block execution.

## 3. Implementation prerequisites

The following work must exist and be reviewed before the corresponding environment exercise can pass.

| Area | Current local implementation | Required before qualification |
|---|---|---|
| Signing workflow | Exact-request/dual-control flow; local result 130 passed and 9 live PostgreSQL tests skipped | Immutable production profile using the reviewed HSM/provider and actual artifact encoding/verifier |
| HSM | Configurable PKCS#11 adapter with allowlists, key pinning, custody checks, and fake-driver tests | Physical HSM/provider review, least-privilege credentials, vectors, HA, failover, and reconciliation behavior |
| Identity | OIDC JWT/JWKS validation, server-owned bindings, mTLS token confirmation, and local negative tests | Real OIDC/workload authorities, trusted edge, revocation/rotation, MFA/step-up, spoofing and environment isolation tests |
| PostgreSQL | Psycopg 3 adapter, four packaged checksummed migrations, and an opt-in live concurrency suite including atomic token consumption; live tests currently skipped | Execute the live suite and review separate migration/runtime roles, pooler behavior, failover, backup, and restore |
| Hybrid tokens | Authenticated issue/consume/introspect/revoke routes, tenant-scoped persistent replay prevention, digest-only storage, real SoftHSM/software ML-DSA local flow | Qualified production PQC signer/custody, real OIDC/mTLS principals, PostgreSQL concurrency/failover/restore, load limits, rotation and relying-party integration |
| Workflows | Durable outbox plus dedicated worker CLI/deployment; production HTTP does not execute approved work inline | Qualified distributed operation, monitoring/backpressure, authenticated dependencies, reconciliation, and dead-event procedures |
| Verification | Separately deployed TLS 1.3/mTLS public-key-only verifier with independent OCI resolution and no HSM credential | Real service interoperability, independent administration/access, actual verifier compatibility, and failure-domain isolation |
| Artifacts | Server-pinned OCI registry/repository/digest resolver, TLS 1.3, optional token/mTLS, bounded reads, no redirects, and digest verification | Target registry authentication/interoperability, digest immutability, network policy, outage/substitution, and large-object behavior |
| Evidence | Immutable-name development files and S3 Object Lock adapter requiring versioning, compliance retention, object versions, and hashes | Real provider/IAM/KMS/retention semantics, immutable restore evidence, outage behavior, and independent access review |
| Certificates | POP enrollment, namespace policy, dual approval, HSM-signed X.509/CRLs, new-key renewal, chains, revocation, and numbered CRLs | Selected algorithm/provider/relying-party interoperability, CA constraints, fresh publication paths, scheduling, compromise, and CP/CPS approval |
| Transparency | PostgreSQL log, inclusion/consistency proofs, signed checkpoints, witnessed state, and immutable evidence integration | Production log operation, independent client verification, real Object Lock evidence, and quarantine enforcement |
| Witnesses | Independently deployable TLS 1.3/mTLS service, pinned remote keys, consistency validation, and fork tests | Independently operated organizations, machines, production key custody, state stores, networks, and failure domains |
| Audit | Transactional success/failure and redacted authentication/authorization/validation-denial events with durable recovery | Production publisher monitoring/backpressure, alert ownership, privacy/redaction review, and retention approval |
| Policy | Canonical signed bundles, pinned signers, distinct-signer thresholds, verification on reload, and generation checks | Live signer custody, approved promotion/rollback evidence, revocation handling, and target-environment signature verification |
| Release | Unsigned local wheel, non-root Containerfile, private Kubernetes baseline, and passing release validator | Signed images, SBOM, pinned/scanned dependencies, build provenance, admission policy, and vulnerability disposition |
| Deployment | Twenty-one-resource private template with separate migration/API/worker/verifier and default-deny networking; not applied | Authorized private overlay, compatible CNI/registry/Object Lock, real secrets/dependencies, HA topology, and deployment evidence |
| Operations | Threat model, gates, rollback triggers, and evidence procedure | On-call, alert routing, tested backup/restore, incident, rotation, rollback, compromise, revocation, and witness-fork procedures |

**Exit:** each required component has an immutable implementation/release reference. Missing implementation keeps its dependent gates `BLOCKED`; it is not a test failure to be waived.

## 4. Environment preparation

### 4.1 Isolate the qualification scope

- Use separate cloud/on-premises projects, namespaces, service accounts, databases, HSM partitions, object stores, and witness state from production.
- Allow network egress only to approved identity, HSM, database, artifact, provenance, object-storage, and witness endpoints.
- Block access to metadata services, arbitrary artifact URLs, management interfaces, and the offline-root network.
- Ensure application administrators cannot administer witness key custody or rewrite witness state.
- Ensure the signing service cannot use verifier credentials and the verifier cannot request HSM signatures.
- Configure sanitized telemetry, immutable evidence retention, time synchronization, and clock-skew alerts.
- Admit only the signed candidate images. Verify that unsigned or altered images are rejected.
- Record configuration hashes and all software/firmware versions before the first test.

### 4.2 Freeze the first profile

Define exactly one profile with:

- Standardized algorithm identifier and maintained provider implementation.
- Exact HSM mechanism and key attributes.
- Exact CMS/COSE/raw/container/firmware encoding, as applicable.
- Maximum artifact/signature sizes and time limits.
- Authorized repository, builder, project, environment, purpose, and key identifier.
- Required human approvals and requester/approver separation.
- Required witness threshold and receipt evidence.
- Actual verifier name/version and its failure behavior for unknown algorithms.
- Explicit deny behavior for every other algorithm, key, environment, and profile.

A capability advertised by only one layer is insufficient. Unknown or proprietary encodings block the profile.

### 4.3 Establish rollback before traffic

- Freeze new writes while preserving reads/evidence where safe.
- Disable the affected profile and key through an approved control; do not delete keys, requests, checkpoints, or audit rows.
- Stop automatic workers for uncertain in-flight HSM operations and open reconciliation records.
- Roll back only to a previously approved release and policy that preserve the minimum cryptographic strength.
- Maintain a list of artifacts/verifiers affected by the candidate and a verifier-specific rollback procedure.
- Exercise this rollback on a harmless test request before starting security and resilience tests.

**Exit:** isolation, profile, release admission, and rollback are demonstrated. G02/G08/G12 prerequisites have reviewable evidence.

## 5. PostgreSQL qualification

### 5.1 Schema, roles, and connectivity

1. Apply the packaged, checksummed migrations in `src/m2pqc/migrations/postgresql/` through a dedicated migration identity using `python -m m2pqc.migrations`; require `--check` at application startup. Do not permit implicit runtime DDL.
2. Revoke runtime DDL and database-owner privileges. Grant only required table/sequence/function access.
3. Use separate runtime, migration, backup, and observability identities with rotated credentials in the approved secret manager.
4. Require authenticated, encrypted database connections and verify server identity.
5. Test connection acquisition, statement/transaction timeouts, cancellation, pool exhaustion, and reconnection without silent retries of uncertain writes.
6. If a transaction pooler is used, prove that request row locks and `pg_advisory_xact_lock` remain on the correct connection/transaction. Disable unsupported pooling modes rather than weakening locking.
7. Capture PostgreSQL, driver, pooler, replication, and storage versions plus migration/configuration hashes.

### 5.2 Correctness and concurrency exercises

Run each exercise against the real database and retain SQL/application/audit correlation IDs:

| Exercise | Required result |
|---|---|
| Concurrent create with same actor/key/body | One request, one canonical response, no duplicate audit or outbox effect |
| Same idempotency key with changed body | `IDEMPOTENCY_CONFLICT`; no new state or key operation |
| Concurrent approvals | Only valid distinct approvals count; stale versions and duplicate approvers fail |
| Certificate create/renewal idempotency | One canonical certificate request per actor/key/body; changed material conflicts without issuance |
| Certificate approval transaction fault | Decision, outbox, and audit enqueue commit or roll back together |
| Concurrent CRL publication | Atomic sequence reservation produces unique ordered numbers; only the latest verified publication advances the relational pointer |
| Certificate outage/restore | Immutable numbered CRLs and revocation state survive without duplicate issuance or resurrected valid status |
| Approval transaction fault | Request decision, outbox, and audit enqueue commit or roll back together |
| Competing outbox workers | Active lease excludes competitors; expired lease is recovered once |
| Worker crash before/after database commit | Recovery follows recorded state without unauthorized duplicate HSM use |
| Retry/dead-event path | Bounded retries; dead event alerts and requires explicit handling |
| Audit crash after log/witness write | Event remains recoverable; republication adds no duplicate leaf |
| Tenant/project filters | Cross-tenant and unauthorized-project reads return no resource or audit data |
| Concurrent token verification | Exactly one request consumes the token; all others return `TOKEN_REPLAYED`; no duplicate lifecycle audit effect |
| Token verify/revoke race | One linearizable winner; revoked tokens cannot later become consumed and consumed tokens cannot become newly revoked |
| Token restart/restore | Consumed and revoked states never return to active; uncertain verification reconciles through introspection without bearer-token recovery |
| Backup/restore | No revoked/superseded policy, approval, key state, or evidence authority is resurrected |

The opt-in live suite covers core idempotency, approval locking, outbox/audit recovery, certificate locking, concurrent CRL sequence reservation, and atomic tenant-scoped token consumption against an isolated disposable schema. Live PostgreSQL tests are currently skipped locally. A skipped test satisfies no row; rows not automated by the suite need separate environment exercises. Execute the suite against the intended database and retain raw results before claiming any pass.

```bash
M2PQC_TEST_POSTGRES_DSN='postgresql://authorized-test-database' \
M2PQC_TEST_POSTGRES_ALLOW=YES \
PYTHONPATH=src python -m unittest tests.test_postgres_integration -v
```

The test identity needs permission to create and drop its unique test schema. Never point this destructive disposable-schema harness at a production schema.

### 5.3 Failover and recovery

- Interrupt a primary during idle, create, approval, outbox lease, and audit publication operations.
- Verify readiness fails when safe writes are unavailable; liveness may remain present without accepting work.
- Reconcile every ambiguous request against database, outbox, HSM, log, and witness records before retry.
- Restore to an isolated clean environment using point-in-time recovery and the approved backup keys/credentials.
- Verify transparency consistency and monotonic policy/revocation state before enabling writes.
- Measure metadata RPO and service RTO against approved targets; initial proposed targets are RPO ≤ 5 minutes and RTO ≤ 60 minutes for the approved regional-loss scenario.
- Repeat under the intended pooler and HA topology, not only a single database node.

**Exit:** zero unexplained writes, zero unauthorized duplicate key operations, tenant isolation intact, approved RTO/RPO measured, and G07/recovery evidence approved.

## 6. HSM and cryptographic-profile qualification

### 6.1 Capability and key ceremony

1. Verify vendor/model/firmware/provider/licensing support for the exact mechanism and standardized encoding. Do not infer support from a product family name.
2. Record HSM partition, HA group, object labels/IDs, mechanism ACLs, firmware, provider, client library, and configuration hashes.
3. Under two distinct security officers, generate separate non-exportable artifact, receipt, and transparency keys in the correct partitions.
4. Set non-extractable/sensitive attributes and permitted mechanisms according to the reviewed vendor profile. Retain attestation/ACL evidence where supported.
5. Restrict application credentials to the minimum partitions, objects, and operations. Security officers and application operators must be distinct.
6. Export public keys/certificates only. No private key, PIN, wrapping secret, or recovery share enters application configuration or evidence bundles.
7. Exercise approved backup/restore or HA synchronization using the vendor’s controlled process; do not treat key export as backup.

### 6.2 Correctness and custody tests

- Pass NIST/provider known-answer tests and at least one independent cross-implementation vector set for every enabled algorithm and encoding.
- Verify negative vectors, wrong encodings, malformed signatures, wrong keys, and unsupported mechanisms fail.
- Attempt direct export, unauthorized wrapping, unapproved mechanism use, and application login outside the broker; all must fail and alert.
- Confirm a caller cannot select an arbitrary key handle or substitute another environment’s key.
- Confirm development keys and profiles cannot be promoted by changing labels or policy JSON alone.
- Have the separate verifier validate every output. Invalid provider output must never produce a completed request or receipt.
- Scan memory dumps, logs, traces, database rows, evidence objects, and crash dumps for private-key material and HSM credentials within the approved test procedure.

### 6.3 Failure and uncertainty tests

For HSM node loss, network partition, timeout after request transmission, provider crash, and failover:

1. Stop automatic retry for any operation whose outcome is uncertain.
2. Mark the request for manual reconciliation with its original evidence intact.
3. Search HSM audit and output/evidence stores by request correlation and key identity.
4. Reconcile whether a signature exists before creating a linked new attempt.
5. Prove no failover causes key export, silent mechanism substitution, corrupted state, or an unauthorized duplicate operation.
6. Measure operation latency separately from queueing and artifact resolution.

**Exit:** G03/G04 and applicable G07/G10/G11 evidence passes; S01/S04/S07 requirements for the selected profile are demonstrated.

## 7. OIDC, workload identity, mTLS, and authorization

### 7.1 Identity configuration

- Use `M2PQC_DEPLOYMENT_MODE=production`; no static development bearer token may authenticate.
- Validate OIDC issuer, audience, authorized party/client, signature algorithm allowlist, expiry/not-before, token type, and required claims using managed key rotation.
- Require phishing-resistant MFA and step-up for sensitive human actions where supported by the approved identity design.
- Issue short-lived, audience-restricted workload identities and mTLS credentials from separate authorities with defined revocation/rotation behavior.
- Derive tenant, environment, actor type, and project scope from verified identity/policy, not caller JSON or headers.
- Strip client-supplied identity headers at the edge and sign/bind verified identity context on internal calls.
- Use distinct human and workload role assignments; a workload cannot act as a human approver.

### 7.2 Mandatory identity matrix

| Case | Expected result |
|---|---|
| Valid requester in approved project/environment | Request accepted under exact policy scope |
| Valid identity changes only tenant/project/environment field | Denied without cross-scope disclosure |
| Workload attempts approval | Denied and audited |
| Requester attempts prohibited self-approval | Denied and audited |
| Expired, not-yet-valid, wrong-issuer, wrong-audience, wrong-algorithm, or malformed token | Denied without key use |
| Revoked privileged human session | Existing privileged access ends within approved bound |
| OIDC signing-key rotation | Valid new keys work; retired/forged keys fail |
| Expired/wrong-CA/untrusted/revoked mTLS certificate | Connection/request denied |
| Spoofed identity headers from client | Headers stripped; spoof fails |
| Production identity uses non-production key/evidence or vice versa | Denied |
| Cross-tenant resource, receipt, or audit lookup | Non-enumerating denial; no data leakage |

Repeat authorization checks after cache expiry, service restart, identity rotation, and database restore. Local tests cover redacted, witnessed denial events; verify the deployed production pipeline, alert delivery, retention, and redaction independently.

**Exit:** G05/G06/G13 and S03 pass with positive, negative, revocation, rotation, and audit evidence.

### 7.3 Hybrid token lifecycle acceptance

1. Assign distinct server-owned `token-issuer`, `token-verifier`, and `token-revoker` roles. Prove caller-supplied subject, issuer, audience, key ID, tenant, or algorithm fields cannot override server configuration.
2. Issue through the real authenticated endpoint and scan lifecycle tables, audit records, routine logs, and problem responses for the bearer value. Only its domain-separated digest and approved metadata may persist.
3. Run concurrent verification through multiple API replicas against the intended PostgreSQL topology. Exactly one may return success; every other request must fail closed with `TOKEN_REPLAYED`. Repeat after API restart and database failover.
4. Race revocation against verification, test stale `If-Match` versions, and attempt every operation from another tenant. Preserve database/audit evidence of the single winner and non-enumerating denials.
5. Interrupt the API after consumption commit but before the response. A retry must not succeed; non-consuming introspection must reconcile the consumed state. Never recover a lost issuance response by storing or replaying the bearer token.
6. Exercise expired, not-yet-valid, malformed, wrong-key, wrong-issuer/audience, classical-only, PQC-only, and altered-signature cases. Public-key-only verification must remain documented as reusable rather than replay safe.
7. Qualify the actual PQC signing provider and custody boundary independently. SoftHSM/software ML-DSA evidence does not satisfy physical-HSM, CMVP, HA, side-channel, rotation, or production-custody requirements.

**Exit:** one consumer under concurrency and recovery, effective revocation, tenant isolation, no bearer persistence, and an explicitly approved signing-provider/custody profile.

## 8. Independent transparency witnesses

### 8.1 Deployment topology

- Deploy at least three witness instances for a recommended 2-of-3 policy, or use another explicitly approved threshold that never falls below the required independent quorum.
- Separate operators/administrative domains, hosts, state stores, network paths, and failure domains. Two replicas managed by the same control plane are not independent organizations.
- Protect each witness signing key with separately approved key custody; pin the log public key and witness public keys by release/configuration.
- Prevent the log operator and application database administrator from rewriting witness state or silently changing witness policy.
- Expose only the minimal countersigning/health interfaces through authenticated private channels.
- Persist every countersigned checkpoint monotonically and retain conflicting material immutably.
- The implementation includes aligned-frontier Merkle consistency proofs and the consistency-proof endpoint. Independently verify proof generation and validation in the deployed release before claiming G10; local exhaustive small-tree tests are not environment evidence.

### 8.2 Witness exercises

| Exercise | Required result |
|---|---|
| Normal append | Checkpoint signature, consistency, root, and tree size verify before countersignature |
| One witness unavailable under 2-of-3 | Quorum remains available; outage alerts; no threshold reduction |
| Two witnesses unavailable under 2-of-3 | Required audit publication/receipt blocks; events remain durable and recoverable |
| Publisher crash after witness write before database mark | Retry returns original leaf/checkpoint and adds no duplicate leaf |
| Same-size checkpoint with different root | Fork detected; conflicting checkpoints preserved; dependent profiles quarantined |
| Previously witnessed prefix rewritten | Fork detected; no new valid countersignature; quarantine triggered |
| Tree size moves backwards/truncation | Rejected and quarantined |
| Old valid checkpoint replayed | Monotonic state rejects regression or labels it non-authoritative |
| Invalid log/checkpoint/witness signature | Rejected with correlated alert and no publication |
| Witness state/storage restored from backup | No witnessed history regression; ambiguous state remains frozen pending reconciliation |
| Independent client verification | Inclusion and consistency proofs verify without control-plane private keys or privileged database access |

### 8.3 Fork response drill

1. Freeze profiles requiring the affected log and stop authoritative publication.
2. Preserve both checkpoint chains, witness state, logs, and access records under chain of custody.
3. Notify all witness operators and incident/security owners.
4. Reconstruct only from independently verified evidence after root cause is understood.
5. Publish a verifiable incident record and obtain explicit approval before reopening the profile.
6. Never resolve the exercise by deleting a fork, resetting witness state, or lowering the threshold.

**Exit:** G10/G15 and the transparency parts of G07/G13 pass with independent verification and a witnessed fork drill.

## 9. Policy, OCI, evidence, and independent-verifier qualification

Exercise the actual deployed adapters before end-to-end acceptance. Local fake-backend results do not satisfy this section.

### 9.1 Strict TLS chain and safe reachability gate

Create a staging-only JSON or YAML manifest containing the registry, every configured witness, and the verifier. Use credential-free HTTPS origins and file paths for the pinned CA and approved mTLS identity; never place registry tokens or private-key contents in this manifest. Replace every `.invalid` placeholder before running the gate.

```json
{
  "schemaVersion": 1,
  "environment": "staging",
  "targets": [
    {
      "name": "registry",
      "kind": "registry",
      "url": "https://registry.example.invalid",
      "caFile": "pki/registry-ca.pem"
    },
    {
      "name": "witness-one",
      "kind": "witness",
      "url": "https://witness-one.example.invalid",
      "caFile": "pki/witness-ca.pem",
      "certificateFile": "pki/witness-client.pem",
      "privateKeyFile": "pki/witness-client-key.pem"
    },
    {
      "name": "verifier",
      "kind": "verifier",
      "url": "https://verifier.example.invalid:8443",
      "caFile": "pki/verifier-ca.pem",
      "certificateFile": "pki/verifier-client.pem",
      "privateKeyFile": "pki/verifier-client-key.pem"
    }
  ]
}
```

Run the packaged gate from `control-plane`, with the manifest and key material readable only through the approved staging credential boundary:

```bash
mkdir -p var/qualification
PYTHONPATH=src .venv/bin/python -m m2pqc.tls_qualification \
  --config /path/to/staging-tls.json \
  --output var/qualification/staging-tls.json
```

The command requires TLS 1.3, `VERIFY_X509_STRICT`, normal hostname verification, a pinned issuing chain, and non-critical peer SKI/AKI values whose key identifiers match. Witness and verifier targets require mTLS. It performs only `GET /v2/` for registry reachability and `GET /health/live` for witness/verifier health; it does not issue, sign, countersign, mutate, or disable verification. Registry HTTP 401/403 proves only TLS and reachability, not artifact authorization. `connectHost` and `connectPort` may direct a connection through an approved port-forward, but certificate hostname verification remains bound to the target `url`.

**Observed local fixture result:** all three simulated staging target types passed, a server without AKI failed strict certificate verification, and a placeholder endpoint failed before network access. **No live staging result has been recorded:** this workspace has no staging manifest or Kubernetes current context. Archive the command output only after running it against the actual staging endpoints, then complete the registry digest, witness, and verifier functional tests below.

### 9.2 Signed policy promotion

1. Promote a canonical bundle signed by the required distinct pinned signers; record signer identities, hashes, approvals, and rollout scope.
2. Prove an unsigned bundle, insufficient signers, duplicate signer, untrusted key, modified payload, old generation, and altered algorithm/encoding are rejected on initial load and every reload.
3. Change or revoke policy after signing/certificate approval; authorization must fail before HSM use.
4. Exercise signer-key rotation and rollback without lowering the signature threshold or enabling classical fallback.

### 9.3 OCI registry and digest integrity

1. Resolve a real digest-pinned blob through the pinned registry/repository with the intended token or mTLS workload identity and private CA chain.
2. Deny another registry, repository, mutable tag, arbitrary URL, redirect, embedded credential, metadata endpoint, and oversized/unknown-length response.
3. Substitute bytes with the same claimed digest, mutate a tag target, truncate the body, delay/reset the stream, and revoke registry authorization. No case may reach HSM use.
4. Repeat through the independent verifier’s own credential and network path; it must not reuse the signer’s cached bytes or resolver identity.
5. Measure supported size classes, throttling, recovery, credential rotation, and registry failover without redirect or digest-policy relaxation.

### 9.4 Object Lock evidence

1. Verify bucket versioning and Object Lock before startup; unversioned, unlocked, governance-only, missing-version, and hash-mismatched objects must fail closed.
2. Write receipts, certificates, chains, and CRLs with compliance retention and approved IAM/KMS policy; independently read each object and validate its content hash and retention metadata.
3. Attempt overwrite, name reuse with different content, delete, retention reduction, and application-administrator policy changes. Preserve denial/audit evidence.
4. Interrupt writes and metadata checks, throttle API calls, rotate credentials/KMS grants, and verify safe recovery without duplicate external effects or acceptance of uncertain evidence.
5. Restore/read evidence in a clean environment under the approved retention/legal policy. A successful object listing is not proof of immutable recovery.

### 9.5 Separate verifier service

1. Deploy the verifier with no HSM or database credential and only its required OCI, policy, evidence, and witness/log access.
2. Verify TLS 1.3, private CA trust, client-certificate identity, audience/scope, certificate rotation/revocation, and denial of unsigned/untrusted callers.
3. Prove the signer cannot bypass the remote verifier and that verifier outage prevents completion rather than triggering a local self-check.
4. Tamper with artifact bytes, signature, provenance, policy, receipt, and evidence references; each must fail independently.
5. Verify network policies prevent verifier-initiated HSM/database access and prevent unrelated workloads from reaching the verifier.

**Exit:** G02/G06/G08/G10/G11/G12/G13 and S04 have deployed-adapter evidence. Any fail-open result stops qualification.

## 10. End-to-end signing acceptance

Run the complete local release validator first and archive its output:

```bash
cd control-plane
python scripts/validate_release.py
```

The current observed local result is **139 tests run: 130 passed and 9 live PostgreSQL tests skipped**, followed by passing OpenAPI, four-migration, 21-resource private-manifest, wheel-content, and isolated-install checks. Six real SoftHSM tests ran. Skips are not passes. This is a regression baseline, not private-environment qualification.

Then run equivalent and environment-specific tests through the deployed production adapters:

1. Create a request with authenticated workload identity and immutable artifact/provenance references.
2. Recompute the artifact digest server-side; prove substituted bytes, length, tag target, and mid-stream replacement abort before HSM use.
3. Validate signed provenance, builder, source revision, build definition, artifact binding, and expiry with production-format fixtures.
4. Require distinct human approvals bound to the exact request hash and version.
5. Change artifact, profile, environment, provenance, request version, or policy after approval; every change must invalidate authorization.
6. Re-evaluate policy immediately before signing and use only the frozen non-exportable key/mechanism.
7. Verify the output independently with the actual production verifier version and encoding.
8. Require witnessed output-verification evidence and validate inclusion/consistency independently.
9. Validate the signed receipt, request binding, evidence age, policy/profile hashes, and limitations.
10. Replay every operation with the same and changed idempotency material; reconcile database, HSM, log, witness, and object-store records.
11. Test cancellation before signing, terminal-state behavior, expiry, stale evidence, receipt tampering, and service-account misuse.
12. Prove removed profiles, old policy bundles, altered encodings, and classical fallback always fail closed.

**Exit:** applicable G02–G13 and S01–S05 pass with raw environment evidence. Performance or successful happy-path requests cannot compensate for a negative-test failure.

## 11. Certificate lifecycle acceptance

Use an isolated private trust domain and an explicitly supported algorithm/provider profile. The local classical X.509 lifecycle is implemented, but none of these environment exercises has run. PQC X.509 remains blocked until a standardized provider/HSM/relying-party path exists.

1. Pin the issuing authority, CA certificate, HSM key, environment, tenant scope, usages, path length, lifetime, and subscriber algorithm in signed policy. Verify arbitrary authority/key selection fails.
2. Exercise proof of possession with the correct and wrong subscriber private keys; malformed/oversized SPKI, POP, names, and lifetime values fail without HSM use.
3. Authenticate every intended SAN type and namespace. Deny unowned DNS/IP/URI/email identities, unauthorized wildcards, common-name/SAN mismatch, cross-tenant requests, and changes after approval.
4. Require distinct human approvals bound to the exact request hash/version; duplicate, workload, requester-self, stale-version, and changed-policy approvals fail.
5. Interrupt issuance before and after HSM use. Invalid provider output, altered SAN/SPKI/issuer/lifetime/extensions, and uncertain signing never become an issued certificate; reconcile before any new attempt.
6. Parse the returned certificate and chain with every intended relying party. Measure chain/signature/handshake sizes, expiry, unknown-algorithm behavior, path constraints, and failure modes.
7. Renew only from the original authorized workload and issued predecessor. Require a new subscriber key and POP, preserve lineage/audit, test overlap and expiry, and prove idempotency under concurrent workers.
8. Revoke for each supported reason and leave state `publishing` until a verified CRL contains the exact serial/reason. Test publisher outage, delayed object visibility, wrong serial/reason, stale CRL, replay, and service restart.
9. Under concurrent revocation/publication, verify unique monotonically reserved CRL numbers, cumulative entries, immutable old objects, atomic latest-publication state, and no overwritten evidence object.
10. Retrieve CRLs through authenticated fresh-CRL paths and actual relying parties. Meet the approved freshness target; routine scheduling, redundant distribution, monitoring, and emergency publication require deployed evidence.
11. Restore database and evidence to a clean environment. Revoked certificates, old CRL sequence numbers, superseded policy, and predecessor lineage must not regress or be resurrected as valid.
12. Exercise issuing-CA freeze/revocation/replacement, trust-chain communication, root recovery, scheduled/emergency CA-key rotation, and old-chain verification.

**Exit:** all applicable C01–C08, shared G01–G15, and resilience requirements pass with raw relying-party, HSM, database, Object Lock, revocation, recovery, and CP/CPS evidence. ACME, cert-manager, OCSP, public trust, and ML-DSA/SLH-DSA X.509 are not covered by this lifecycle and need separate implementations and qualification.

## 12. Resilience, capacity, and operability

### 12.1 Load and soak

- Sustain at least 2× approved forecast peak for 60 minutes for each approved artifact-size class.
- Run a 24-hour representative soak including approvals, retries, witnessing, receipt generation, and failure traffic.
- Record p50/p95/p99 latency, HSM time, queue time, artifact resolution, witness latency, error classes, saturation, and storage growth.
- Prove per-tenant quotas and backpressure prevent one tenant from starving others or emergency operations.
- Require zero unauthorized/duplicate key operations and no unbounded queue, memory, connection, goroutine/thread, or storage growth.

### 12.2 Fault injection

Exercise zone loss, worker/API termination, database failover, HSM node loss/partition, registry/provenance outage, object-store outage, witness loss, clock skew, and network partition.

For every fault, verify:

- Readiness and alerts reflect the failed dependency without leaking details.
- No software key, weaker profile, arbitrary URL, signer self-check, or lower witness quorum is substituted.
- In-flight work is either safely retryable or explicitly awaiting reconciliation.
- Audit and transparency evidence remain consistent after recovery.
- Restoration does not resurrect revoked/superseded policy, deleted approvals, or unwitnessed state as authoritative.

### 12.3 Operational drills

Execute and timestamp:

- On-call alert acknowledgment and escalation.
- Database point-in-time restore and clean-room reconciliation.
- HSM failover and uncertain-operation reconciliation.
- Scheduled and emergency key rotation; old artifacts remain verifiable while retired keys cannot sign new requests.
- Signing-key compromise freeze, inventory, replacement, and controlled reopening.
- Witness loss and transparency fork quarantine.
- Region loss and approved RTO/RPO recovery.
- Release rollback without cryptographic downgrade.
- Secret/log/crash-dump scan and incident evidence preservation.

**Exit:** proposed capacity/soak targets and approved SLO/RTO/RPO are measured; G13/G15, S05/S07, and resilience criteria pass.

## 13. Immediate stop and rollback triggers

Stop writes and notify the incident commander if any of these occurs:

- Private key or HSM credential becomes exportable, appears in application storage/logs, or crosses its approved boundary.
- Any cross-tenant/project/environment data access or unauthorized key operation succeeds.
- An invalid signature, wrong artifact, stale approval, or altered policy produces a completed request or fresh receipt.
- A removed algorithm, software fallback, arbitrary key handle, or lower witness threshold is accepted.
- An uncertain HSM operation is automatically retried or cannot be reconciled.
- Duplicate workers cause duplicate external effects or divergent request/audit state.
- A transparency fork, truncation, invalid witness signature, or witness-state regression is observed.
- Required evidence is lost, silently rewritten, or bypassed.
- Restore/failover resurrects denied policy, retired keys, revoked state, or unwitnessed authority.
- Critical/high security findings, uncontrolled resource growth, or approved SLO/RTO/RPO failure blocks the intended scope.

Preserve evidence, freeze affected profiles/keys, reconcile in-flight work, and use the pre-tested rollback. Do not resume until the exact failed test is corrected and rerun with downstream regression evidence.

## 14. Evidence package

Store the evidence index in immutable, access-controlled storage with retention and legal/compliance approval. Suggested layout:

```text
qualification/<qualification-id>/
  scope/                  # approvals, RACI, inventory, diagrams, profile and policy hashes
  release/                # source revision, image signatures/digests, SBOM, provenance, scans
  environment/            # versions, topology, sanitized configuration hashes
  postgres/               # migrations, concurrency, failover, restore and reconciliation results
  hsm/                    # ceremony, ACL/custody, vectors, negative tests, failover and reconciliation
  identity/               # authorization matrix, token/mTLS rotation and revocation tests
  hybrid-tokens/          # concurrency, replay, revocation, restart, redaction and relying-party evidence
  policy/                 # signer custody, signed bundles, promotion, reload and rollback tests
  artifacts/              # OCI identity, digest/substitution, redirect, outage and size-class tests
  evidence-store/         # Object Lock/IAM/KMS/retention, tamper, outage and recovery tests
  verifier/               # mTLS deployment, isolation, independent resolution and negative checks
  transparency/           # checkpoints, witness identities, proofs, outages, fork drill
  signing/                # positive/negative flows, verifier interoperability, receipt validation
  certificates/           # POP/SAN, approvals, issuance, renewal, CRLs, relying parties and CA drills
  resilience/             # load, soak, chaos, RTO/RPO and alert measurements
  operations/             # on-call, rollback, rotation, compromise and recovery exercises
  external-review/        # cryptographic review, penetration test, remediation and retest
  decision/               # gate register, residual risks, exceptions, signatures and approved scope
```

Do not place private keys, PINs, bearer tokens, unredacted connection strings, artifact secrets, or sensitive screenshots in this package. Hash and sign the index; retain raw tool output, commands, environment identity, timestamps, reviewers, and remediation commits.

## 15. Final go/no-go review

Copy this register into the qualification record and link every cell to evidence:

| Gate group | Required decision evidence | Status |
|---|---|---|
| G01–G04 | Ownership, standardized profile, cryptographic correctness, HSM custody | NOT ASSESSED |
| G05–G09 | Identity, request/state integrity, no downgrade, parser robustness | NOT ASSESSED |
| G10–G13 | Independent transparency/receipts, supply chain, observability/privacy | NOT ASSESSED |
| G14–G15 | External review and exercised operations | NOT ASSESSED |
| S01–S07 | Format/provenance/dual control/independent verification/rollout/firmware/rotation, as applicable | NOT ASSESSED |
| C01–C08 | Certificate standards/relying parties/enrollment/chains/renewal/revocation/CA constraints/CP-CPS | NOT ASSESSED |
| Resilience | Capacity, soak, failover, chaos, backup/restore, approved RTO/RPO/SLO | NOT ASSESSED |
| Release scope | Explicit repositories, projects, artifact types, verifier cohorts, HSM keys and witness policy | NOT ASSESSED |

A limited production decision requires:

- Every applicable common gate plus the signing and/or certificate gates for the exact requested scope `PASSED`, with no implicit waiver.
- Critical/high external-review findings resolved and retested.
- Signed release, on-call ownership, backup, failover, rollback, compromise, revocation where applicable, and witness-fork drills complete.
- An explicit allowlist of repositories, artifact types, verifier cohorts, certificate identities/relying parties, environments, profiles, and HSM keys; everything else denied.
- No production dependency on development keys, static identities, SQLite, same-process verification, or local witnesses.
- Written residual-risk acceptance with owner, compensating control, expiry, and rollback trigger where permitted.
- Named security, HSM, platform, product, and operations approvers signing the same immutable evidence index.

Cryptographic correctness, key non-exportability, tenant isolation, no silent downgrade, and root-key isolation are not waivable. Expansion to another algorithm, HSM firmware, provider, format, CI system, verifier family, region, or witness policy re-enters qualification.

**Final decision:** `GO` / `NO-GO`  
**Approved scope and expiry:**  
**Signatures and immutable evidence-index digest:**

The certificate lifecycle is implemented locally only for explicit classical private-X.509 profiles. Its production decision remains `NO-GO` until the certificate exercises above and C01–C08 are satisfied. ACME, cert-manager, OCSP, public trust, and ML-DSA/SLH-DSA X.509 require separate implementation and qualification.
