# M2PQC Continuity Plane Architecture

**Status:** locally tested private-cloud/on-premises release candidate; no live private deployment or production approval.  
**Implemented local scope:** provenance-bound signing, policy-controlled classical X.509 lifecycle, independent verification, OCI/Object Lock integration boundaries, witnessed transparency, and private deployment manifests.  
**Security posture:** offline root CA, non-exportable operational keys in supported HSM partitions, dual control for sensitive operations, no silent algorithm fallback, and rehearsed recovery.

## 1. Purpose and differentiation

M2PQC joins capabilities that are commonly separate products:

1. Discover cryptographic exposure and assign ownership through the existing Exposure Toolkit.
2. Model relying-party and verifier capabilities before changing production cryptography.
3. Issue certificates and sign artifacts only under versioned, environment-specific policy.
4. Re-hash artifacts and validate provenance before using an HSM-backed key.
5. Independently verify outputs and attach evidence-backed verification receipts.
6. Publish auditable events to a Merkle transparency log with witnessed checkpoints.
7. Exercise revocation, rollback, restoration, and key compromise before production approval.

The intended distinction is **migration continuity**, not a claim that M2PQC is already objectively superior to another CA or signing product. Superiority must be demonstrated against agreed interoperability, resilience, security, and operability measurements.

## 2. Non-goals and hard constraints

- No invented cryptographic primitives, proprietary “hybrid” encodings, or homegrown composite signatures.
- No ordinary online API for root-key creation, export, recovery-share reconstruction, or administrative HSM access.
- No private-key material in the database, object store, application logs, receipts, or API responses.
- No automatic fallback from an approved PQC or hybrid profile to classical cryptography.
- No assumption that PQC certificates work in current browsers, proxies, firmware verifiers, or ACME clients without testing.
- No software-isolated production keys. A software-key development profile must be conspicuously labeled and must never be described as HSM-equivalent.
- No active-active cross-region replication of signing keys unless the selected HSM and security review explicitly support that model.
- No production claim based only on unit tests, a successful demo, or completion of this architecture.

## 3. Trust zones and actors

| Zone | Contents | Trust rule |
|---|---|---|
| Untrusted clients | Administrators, CI runners, enrollment clients, verifiers | Authenticate every request; never trust a caller-supplied digest, identity, or policy decision alone. |
| Edge/access zone | OIDC integration, mTLS terminators, workload-identity validators, request-size and rate controls | Forward verified identity context with bounded lifetime; strip client-supplied identity headers. |
| Control-plane zone | Stateless APIs, policy engine, workflow/orchestration, approval service, artifact resolvers | May authorize work but cannot export keys or arbitrarily alter approved requests. |
| Cryptographic zone | Signing executor, CA issuer, HSM brokers, HSM partitions | Only minimal services can request specific key operations; keys are non-exportable. |
| Offline ceremony zone | Offline root, backup media, recovery shares, ceremony workstation | Physically and administratively separated; online services have no route to it. |
| Evidence zone | Transparency log, independent verifier, witnesses, immutable evidence storage | Evidence cannot be silently rewritten by the online control plane. |
| Data zone | PostgreSQL, durable object storage, outbox/event dispatcher | Stores metadata and encrypted artifacts as required, never plaintext private keys. |

Actors are human administrators, two-person approvers, CI workloads, certificate enrollees, relying-party verifiers, HSM/security officers, transparency witnesses, and disaster-recovery operators. Human and workload identities are distinct and non-interchangeable.

## 4. Component model

### 4.1 Access and identity

- Administrative access uses the organization’s OIDC provider, phishing-resistant MFA where supported, short sessions, and step-up authentication for sensitive actions.
- CI and service access uses short-lived workload identity plus mTLS. Static CI tokens are not the target production model.
- Every authorization decision includes tenant, environment, workload, repository/project, artifact purpose, algorithm profile, and policy version.
- Tenant and environment identifiers are derived from authenticated identity and validated against the request; clients cannot cross boundaries by changing a JSON field.
- Internal service calls are authenticated and authorized independently. Network location alone grants no privilege.

### 4.2 API and workflow control plane

Stateless, multi-AZ services expose the versioned API in `openapi.yaml`. PostgreSQL transactions own request state, optimistic versions, approval records, and idempotency records. A transactional outbox hands work to durable workflows.

A workflow—not an HTTP request thread—coordinates artifact resolution, provenance validation, policy checks, HSM operations, output verification, transparency submission, and receipt creation. Every transition records actor, request ID, policy bundle hash, input hash, timestamp, and outcome.

### 4.3 Migration digital twin

The digital twin combines:

- Exposure Toolkit inventory: algorithm, protocol, library, certificate, key, location, owner, criticality, and migration state.
- Verifier profiles: actual client/firmware/proxy capabilities, supported algorithms, chain constraints, maximum certificate/signature/handshake sizes, revocation behavior, and rollout cohort.
- Cryptographic profiles: immutable algorithm and encoding choices, chain shape, signature envelope, lifetime, renewal, and permitted purposes.
- Experiment results: handshake, chain validation, artifact verification, size/latency observations, and interoperability failures from a controlled environment.

A simulation produces explicit `compatible`, `conditional`, or `incompatible` findings with evidence references. It does not modify enforcement policy. Promotion requires a signed decision, tested canary cohort, and rollback policy. An inventory assertion without a real verifier test is marked unverified.

### 4.4 Policy and algorithm agility

Policies are versioned, signed, reviewable bundles. A bundle pins:

- Allowed signature/certificate algorithms and standardized identifier/encoding rules.
- Permitted signature envelopes and certificate chain shapes.
- Environments, artifact types, certificate usages, key stores, and HSM partitions.
- Provenance, approval, identity, lifetime, renewal, revocation, and transparency requirements.
- Eligible verifier cohorts and rollout/rollback constraints.

Changing algorithms means creating and approving a new bundle, simulating its effect, canarying it, and promoting it deliberately. Application integrations use stable profile names or capabilities rather than embedding algorithm-specific key handling. “Agile” never means accepting every algorithm advertised by a caller.

The local release candidate verifies canonical JSON policy signatures, pinned signer keys, and distinct-signer thresholds on every reload. Signing and certificate operations bind the verified bundle hash and reject policy changes after approval. Production startup refuses unsigned or under-signed policy. Live signer custody and promotion procedures remain environment qualification items.

### 4.5 Provenance-bound signing gateway

The signing gateway handles code, firmware, containers, and release metadata through the same policy core, with format-specific adapters.

1. Authenticate the workload with short-lived identity and mTLS.
2. Authorize tenant, environment, project, purpose, profile, and artifact source.
3. Create an idempotent request and bind its canonical hash to the exact artifact digest, source, provenance, profile, environment, and expiry.
4. Resolve only the server-pinned OCI registry and repository through an exact SHA-256 digest reference. Arbitrary registries, repositories, tags, URLs, and redirects are denied.
5. Read through TLS 1.3 with optional registry token/mTLS authentication, enforce byte/time limits, compute the digest on the server, and compare it with the immutable reference.
6. Fetch and cryptographically validate signed provenance. Verify builder identity, source revision, build definition, environment policy, and artifact binding. The local executable provenance envelope is explicitly a development test format, not production CI interoperability evidence.
7. Evaluate policy and required approvals. An approval is valid only for the exact request hash and version.
8. Re-evaluate the current policy immediately before signing; revoke or downgrade events invalidate stale approval.
9. Ask the HSM broker for one permitted operation using a non-exportable key. The broker cannot accept caller-selected arbitrary key identifiers.
10. Encode the signature with a maintained provider and the standardized profile.
11. A separately deployed verification path resolves the artifact independently, recomputes its digest, validates signature/provenance/policy binding, and records the result.
12. Commit the event to the transparency log and obtain an inclusion proof under a checkpoint eligible for witness validation.
13. Store the signature, evidence references, and signed verification receipt; only then mark the request completed.
14. Dispatch the result through the outbox. Consumers use the request ID and receipt hash idempotently.

A changed artifact, digest, provenance document, environment, algorithm profile, or policy snapshot creates a different request hash and requires fresh approval. Replays return the original result only when actor, idempotency key, and canonical request body all match.

### 4.6 Certificate lifecycle service

The local certificate service implements policy-controlled enrollment, proof of possession, namespace restrictions, dual approval, HSM-signed X.509/CRL data, independent output checks, new-key renewal, chain retrieval, revocation, and authenticated fresh-CRL retrieval. Every CRL is a cumulative immutable numbered evidence object; relational state reserves its sequence and records the latest verified publication. Revocation remains incomplete until the exact serial and reason are observed in a verified CRL.

- Subscriber private keys never enter the service. Subscriber public keys and proof of possession are validated before issuance; renewal requires a new key unless an explicit policy exception is introduced and qualified.
- Authorities and key identifiers are pinned by signed profile and server configuration. The caller cannot select an arbitrary CA or HSM key.
- The executable X.509 provider currently supports only explicit Ed25519, RSA-SHA256, and ECDSA-SHA256 profiles. Development Ed25519 software keys are not PQC. ML-DSA identifiers must follow RFC 9881, and any future composite profile requires explicit RFC 10073 support and independent interoperability tests.
- Parallel classical and PQC chains remain an explicit future deployment strategy. No “hybrid” label is treated as evidence of relying-party compatibility.
- DNS namespace and wildcard policy are enforced locally. IP, URI, and email SANs are preserved and verified in issued output; production ownership validation for every intended SAN type remains a qualification requirement.
- CRL freshness and reason codes are validated locally. Redundant distribution, routine scheduled regeneration, monitoring, and relying-party behavior require environment implementation and evidence.
- ACME, cert-manager, OCSP, public CA trust, and ML-DSA/SLH-DSA X.509 are not implemented. They must not be inferred from the private API lifecycle.
- Root ceremonies remain offline. Issuing-CA usages, path length, lifetime, environment, and tenant scope require profile/provider verification before production.

### 4.7 HSM boundary and key hierarchy

The exact algorithms and PKCS#11 mechanisms remain unselected until HSM vendor, model, firmware, provider, and licensing capabilities are verified.

```text
Offline root CA (ceremony-only, backup/recovery shares)
└── Environment-specific issuing CA (non-exportable HSM key)
    └── End-entity certificate (subscriber-owned key)

Separate operational signing hierarchy
├── Code-signing key (environment/purpose scoped, non-exportable)
├── Firmware-signing key (product/environment scoped, non-exportable)
├── Transparency/receipt signing key (separate purpose)
└── Service identity keys (separate from artifact and CA keys)
```

No key is reused across artifact signing, CA issuance, service authentication, transparency, and receipt signing. HSM credentials are held by a broker with least-privilege partition access. Security officers, application operators, and approvers are separate roles. Key activation/deactivation, rotation, backup, and restore follow dual-control runbooks.

### 4.8 Transparency and evidence

A hash chain alone does not prevent log splitting or silent truncation. M2PQC therefore uses:

- Canonical, deterministic audit/event leaves with schema version and domain separation.
- An append-only Merkle tree with inclusion and consistency proofs.
- Signed checkpoints with tree size, root hash, log identity, and timestamp.
- Independent witnesses that verify consistency before countersigning checkpoints.
- Client-verifiable inclusion from event leaf to checkpoint, and consistency between checkpoints.
- Fork detection and quarantine procedures. Conflicting checkpoints are preserved as evidence, never overwritten.

Transparency proves what was logged; it does not by itself prove an artifact benign, provenance accurate, or a key uncompromised. Receipts state those limits.

Development evidence uses immutable object names but ordinary local files, which are not a compliance retention boundary. Production startup requires S3-compatible Object Lock evidence with bucket versioning, compliance-mode retention, returned object versions, and content hashes. Signing receipts, certificates, chains, and CRLs use the same evidence interface. Provider IAM/KMS, retention governance, consistency, and recovery still require target-environment qualification.

### 4.9 Independent verification receipts

The verifier is a separately deployed TLS 1.3/mTLS workload with read-only policy/evidence access, its own pinned OCI resolver, and no HSM or database signing credential. It recomputes the artifact digest and checks the signature, request binding, provenance result, and signed policy bundle. Certificate-chain and revocation checks remain explicit profile/evidence requirements rather than an implicit universal fresh-validity claim.

The production signer calls this remote verifier and cannot mark work complete merely from its own self-check. Local artifact resolution is permitted only when the verifier is explicitly configured with `"deploymentMode": "development"`. Independent administration, network/failure-domain separation, and actual relying-party interoperability remain environment gates.

A receipt includes the artifact and signature digests, key/certificate identifiers, profile and policy hashes, request ID, verification result, evidence references, and validation time. A cached receipt is labeled with its evidence age and is never represented as a fresh revocation or policy check.

## 5. State and consistency

### Signing request states

```text
draft is not exposed by the API
pending-approval -> approved -> queued -> fetching -> verifying-provenance
                 -> signing -> verifying -> completed

pending-approval -> rejected | cancelled | expired
approved/queued/fetching/verifying-provenance -> cancelled (if no signing began)
Any active state -> failed (terminal; explicit reason class)
signing -> failed requires reconciliation before retry to determine whether a signature exists
```

`completed` is possible only after independent verification and required evidence publication. A new attempt uses a new request or a server-linked retry generation; it must not erase the original evidence.

### Certificate request states

```text
pending-validation -> pending-approval -> approved -> queued -> issuing -> issued
pending-validation/pending-approval -> rejected | cancelled | expired
Any active state -> failed
issued -> revoked | expired
```

Renewal creates a new certificate resource linked to its predecessor. Revocation is an auditable action, not deletion. State transitions use compare-and-swap versions and database constraints so duplicate workers cannot perform duplicate HSM operations.

## 6. Failure behavior

| Dependency/event | Required behavior |
|---|---|
| HSM unavailable or mechanism unsupported | Stop issuance/signing; do not substitute software keys or another algorithm. Retry safely after reconciliation. |
| Database unavailable | Do not accept new work or advance workflows; liveness may remain up while readiness fails. |
| Artifact store/source unavailable | Keep request retryable; never sign an unverified digest. |
| Provenance invalid or missing | Reject under policy; missing provenance is not treated as valid. |
| Transparency unavailable | Do not issue a completed production receipt when transparency is mandatory. Preserve pending work. |
| Witness unavailable | Follow approved witness threshold policy; label unwitnessed checkpoints and block profiles that require witnessed evidence. |
| Independent verifier unavailable | Do not mark signing complete. Never replace verification with the signer’s self-check. |
| CRL/OCSP publication failed | Revocation workflow remains incomplete and alerts; stale responses are monitored against explicit freshness limits. |
| Policy bundle changed or revoked | Re-evaluate before key use; stale approvals do not survive a disallowed change. |
| Witness/log fork detected | Quarantine log, stop profiles requiring that log, preserve evidence, invoke incident procedure. |
| Receipt/evidence cache stale | Return explicit staleness; do not claim fresh verification. |
| Region lost | Restore from tested backups in the designated recovery region; no implicit cross-region key cloning. |

Readiness exposes only sanitized dependency status. Errors never reveal HSM PINs, partition credentials, secret URLs, artifact contents, or another tenant’s resource existence.

## 7. High availability, recovery, and continuity

- Deploy stateless components across at least three failure domains where the private platform supports them; use anti-affinity and disruption budgets.
- Use PostgreSQL synchronous or otherwise explicitly assessed replication, point-in-time recovery, transactionally consistent outbox events, and regular restore tests.
- Use versioned, durable object storage with immutability controls for evidence; test restoration rather than trusting backup success messages.
- Deploy HSMs in a supported HA group with measured failover. Test duplicate-operation protection during network partitions.
- Publish CRLs and OCSP through redundant, cached serving paths with monitored freshness and emergency signing procedures.
- Maintain an offline root recovery runbook, geographically separated encrypted backups, recovery-share custody, and a clean-room ceremony environment.
- Recovery can intentionally be slower than ordinary service. Correct key custody and evidence integrity take precedence over availability.
- Initial proposed targets are in `PRODUCTION_GATES.md`; actual RTO, RPO, throughput, and SLO commitments require owner approval and measured exercises.

## 8. Delivery and qualification state

The local product surface now includes the shared control plane, signing workflow, classical certificate lifecycle, authenticated single-use hybrid-token lifecycle, SoftHSM/software ML-DSA development provider, signed policy, remote verifier, OCI resolver, Object Lock evidence, PostgreSQL migrations, remote witnesses, transparency proofs, strict staging TLS qualification gate, and private Kubernetes baseline. This completes the locally implementable release candidate; it does not complete deployment qualification.

1. **Local regression — observed:** 139 tests discovered, 130 passed, and 9 opt-in live PostgreSQL tests skipped. Six real SoftHSM tests ran. OpenAPI, four migrations, 21 private Kubernetes resources, wheel contents, and isolated installation passed their structural checks.
2. **Private integration qualification — not run:** real PostgreSQL, HSM/provider, OIDC/mTLS edge, OCI registry, Object Lock, independent verifier/witness administration, CI/provenance, relying parties, and certificate revocation distribution.
3. **Production signing promotion — not approved:** requires signed images/SBOM/provenance/admission, interoperability, HA/DR, load/soak/chaos, backup/restore, external review, and all applicable common/signing gates.
4. **Certificate interoperability and lifecycle promotion — not approved:** requires a standardized supported profile, real relying-party matrix, CA constraints, renewal/revocation freshness, compromise/root recovery, and CP/CPS approval. PQC X.509, ACME, cert-manager, and OCSP remain outside the implemented local surface.

Every new algorithm, HSM firmware, provider, format, CI system, verifier family, certificate profile, region, or witness policy re-enters qualification.

## 9. Deployment boundary

This repository contains design, API contracts, an unsigned local wheel, a non-root container definition, and a 21-resource private Kubernetes baseline. The local release candidate implements OIDC/mTLS token binding, PKCS#11, four checksummed PostgreSQL migrations, authenticated hybrid-token issuance/consuming verification/introspection/revocation with digest-only persistence, a dedicated worker, signed policy bundles, a separately deployed mTLS verifier, OCI digest resolution, S3 Object Lock evidence, policy-controlled classical certificate enrollment/issuance/renewal/revocation, numbered CRLs, remote witnesses, inclusion/consistency proofs, redacted denial auditing, and witnessed signing receipts. Local validation reports 139 tests run with 130 passed and 9 live PostgreSQL tests skipped.

No live private deployment has occurred and no production gate has passed. Real registry/cloud/HSM/identity/database interoperability, independent organizational witness operation, CI/provenance and relying-party interoperability, signed images/SBOM/admission, HA/DR, resilience exercises, external review, routine CRL scheduling/distribution, and certificate trust operations remain unqualified. The OCI and Object Lock adapters have passed fake-backend tests only. Development Ed25519 keys are neither PQC nor HSM-equivalent, and no ML-DSA/SLH-DSA X.509 support is claimed. Implementation and validation must run in the owner’s private environment or another explicitly authorized environment; these documents do not authorize public exposure. Use `QUALIFICATION_RUNBOOK.md` for private-environment evidence and promotion.
