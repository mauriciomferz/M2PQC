# M2PQC Control Plane Threat Model

**Status:** threat model for the locally implemented private release candidate and its proposed production deployment. It is not a completed security assessment. Local tests establish regression evidence only; required environment controls remain acceptance obligations and no production gate has passed.

## 1. Security objectives

1. Operational private keys remain non-exportable and usable only for authorized, policy-bound operations.
2. The artifact certified by the signer is byte-for-byte the artifact requested and verified.
3. Certificate identities are authenticated and issued only under approved policy.
4. Approvals are fresh, attributable, non-transferable, and bound to an exact immutable request.
5. PQC migration cannot silently downgrade to classical cryptography or an unapproved profile.
6. Audit and transparency evidence is append-only, verifiable, and resistant to undetected forks.
7. Tenant and environment isolation survives malformed requests, stolen credentials, retries, and recovery.
8. Compromise and dependency failures have rehearsed containment and recovery paths.

## 2. Assets and trust assumptions

**Assets:** offline root and issuing CA keys; code/firmware/transparency/receipt signing keys; hybrid-token Ed25519 keys and wrapped ML-DSA seeds; AES seed-wrapping keys; HSM credentials; subscriber identities; artifact and provenance integrity; approval authority; policy bundles; tenant inventory; transparency checkpoints; evidence and database backups; service and workload identities.

**Trusted only within a narrow role:** HSM firmware/provider, OIDC and workload-identity issuers, policy authors and approvers, CI provenance builders, artifact registries, PostgreSQL, object storage, time sources, witness operators, container/runtime platform, and deployment supply chain.

No component is assumed infallible. Controls limit what a compromised component can do and require independent checks for high-impact claims. The offline root and HSM recovery shares must remain inaccessible to ordinary online administrators.

## 3. Threat register

| ID | Threat and attacker path | Required controls | Mandatory negative test / detection |
|---|---|---|---|
| T01 | Rogue or compromised CI runner requests a signature for an unauthorized repository, environment, or artifact. | Short-lived workload identity + mTLS; project/repository/environment binding; allowlisted artifact resolver; least-privilege policy. | Valid token for project A cannot sign project B or production; event and denied decision are audited. |
| T02 | Artifact/digest substitution: caller supplies digest A while the registry returns B, or mutable tag changes after approval. | Immutable digest reference; server-side streaming hash; size/digest comparison; exact request hash; approval revalidation. | Modified bytes, changed tag target, wrong length, and mid-stream replacement all abort before HSM use. |
| T03 | Artifact resolver SSRF or credential leakage through arbitrary URL/redirect. | Typed resolvers and registry allowlists; no arbitrary URL fetch; redirect disabled or strictly rebound; network egress policy. | Link-local, loopback, internal metadata, cross-registry redirect, and embedded-credential inputs are denied and redacted. |
| T04 | Forged, expired, or mismatched provenance. | Verify signatures and trusted builder identity; bind source revision/build definition/artifact digest; policy-controlled grace only. | Wrong artifact, builder, repository, branch, source revision, or expired statement fails closed. |
| T05 | Replay or idempotency confusion creates duplicate signatures or returns another request’s result. | Actor-scoped idempotency key + canonical body hash; unique database constraint; request expiry; linked reconciliation generation. | Same key/different body returns conflict; duplicate workers produce one authorized operation and correlated evidence. |
| T06 | Approval tampering or time-of-check/time-of-use change after approval. | Two-person rules; distinct approver and requester where required; expected request hash and version; re-evaluate immediately before signing. | Artifact/profile/environment/policy change invalidates approval; self-approval is rejected where separation is required. |
| T07 | Stolen administrator OIDC session changes policy or approves malicious work. | Phishing-resistant MFA, step-up, short sessions, dual control, signed policy bundles, scoped roles, immutable audit. | Single admin cannot change production policy and approve its own use; revocation terminates active privileged sessions. |
| T08 | Algorithm downgrade or rollback to a vulnerable policy/profile. | Immutable versioned profiles; allowed-set policy; minimum policy generation; signed promotion; simulation/canary; no fallback. | Removed PQC profile, altered encoding, older bundle, or classical fallback is denied even with a valid old request. |
| T09 | HSM operator or application host extracts or misuses a key. | Non-exportable keys; partition and mechanism ACLs; dual-control ceremonies; broker-only access; no key material in memory longer than operation requires. | Export, wrap without authorization, direct application login, and unauthorized mechanism/key usage fail; HSM audit is reconciled. |
| T10 | HSM compromise or malicious provider returns invalid signatures. | Maintained provider; known-answer/cross-implementation tests; independent output verification; firmware qualification. | Invalid provider output never becomes a completed request; suspect firmware is quarantined. |
| T11 | CA key compromise enables unauthorized certificate issuance. | Offline root; constrained issuing CA; HSM issuance ACLs; issuance transparency/audit; revocation and replacement runbooks. | Exercise detection, issuance freeze, issuing-CA revocation, trust-chain replacement, and relying-party communication. |
| T12 | Root-key compromise or loss destroys the trust anchor. | Offline ceremony, dual control, recovery shares, geographically separated backups, clean-room recovery. | Recovery drill reconstructs service without online root access; suspected compromise triggers planned root replacement, not silent reuse. |
| T13 | Transparency log is rewritten, truncated, or forked for different auditors. | Append-only Merkle tree; inclusion/consistency proofs; signed checkpoints; independent witnesses; immutable conflicting evidence. | Inconsistent checkpoint or conflicting same-size root triggers fork alert, quarantine, and enforcement block for dependent profiles. |
| T14 | Database and transparency log disagree after partial failure. | Transactional state/outbox; workflow reconciliation; evidence references; completed only after required proof. | Crash between HSM use, database commit, and log submission reconciles without losing or duplicating evidence. |
| T15 | Tenant or environment crossing through IDs, caches, receipts, or object paths. | Server-derived tenant context; scoped authorization on every fetch; partition prefixes; cache keys include tenant/environment/policy; negative ACL tests. | Cross-tenant IDs return non-enumerating denial; production identity cannot use non-production key or evidence. |
| T16 | Receipt falsely claims current validity or independent verification. | Separate verifier identity; validation timestamp; evidence age; explicit checks and limitations; signed receipt; fresh revocation check where requested. | Stale, revoked, incomplete, or signer-self-verified receipt cannot be represented as fresh independent verification. |
| T17 | Revocation is delayed, suppressed, or served stale. | Cumulative numbered CRL objects; atomic sequence/latest-publication state; verified serial/reason before completion; redundant production publication and freshness monitoring. OCSP requires a separate qualified implementation. | Publisher outage and stale responder are detected; failed publication leaves revocation incomplete; relying-party behavior matches documented failure policy. |
| T18 | Malicious enrollment obtains a certificate for another identity. | Per-SAN validation; proof of possession; enrollment authorization; approval policy; exact request binding. | Wrong private key, unowned DNS/IP/URI, wildcard outside scope, and SAN changes after approval are rejected. |
| T19 | Oversized certificates/signatures or chains cause handshake/firmware verifier failure or resource exhaustion. | Digital-twin limits; actual verifier tests; size ceilings; canary cohorts; bounded parsing. | Boundary and over-limit objects fail safely without service crash or silent truncation. |
| T20 | Malformed CSR, SPKI, CMS/COSE, certificate, provenance, or proof input exploits a parser. | Maintained parsers; strict canonical validation; memory/time/size limits; sandboxed adapters; fuzzing. | Corpus and fuzz cases produce controlled errors, no panic, no key use, and no cross-request data exposure. |
| T21 | Denial of service exhausts HSM operations, artifact bandwidth, database connections, or approval queues. | Per-identity/tenant quotas; concurrency and artifact limits; backpressure; HSM queue isolation; prioritized revocation/emergency operations. | Flood from one tenant cannot starve others or revocation; overload returns bounded retryable errors. |
| T22 | Inventory or verifier-profile poisoning causes unsafe rollout decisions. | Signed snapshot provenance; authenticated collectors; owner review; evidence age; real test requirement; policy diff review. | Unverified capability assertion cannot promote a production profile; stale snapshots produce conditional/incompatible findings. |
| T23 | Malicious or compromised dependency/release image enters production. | Pinned and scanned dependencies; SBOM; signed build provenance; reproducible or independently attested builds; admission policy. | Unsigned/unapproved image and altered dependency fail deployment admission. |
| T24 | Backup/restore rolls back policy, revocation, or request state. | Consistent snapshots; monotonic policy/revocation generations; post-restore reconciliation; transparency consistency check; freeze on ambiguity. | Restore drill proves revoked keys/certificates and denied policies are not resurrected. |
| T25 | Clock manipulation extends approvals/certificates or makes stale evidence appear fresh. | Authenticated time sources; monotonic timers where appropriate; bounded clock skew; timestamp audit. | Excess skew blocks issuance/approval freshness and raises an alert. |
| T26 | Sensitive information leaks through logs, errors, traces, analytics, or screenshots. | Structured redaction; no secrets/key material; restricted inventory access; retention controls; sanitized health endpoints. | Automated secret scanning and negative log tests find no tokens, private keys, HSM credentials, or credential screenshots. |
| T27 | A token attacker removes the PQC signature, substitutes a classical algorithm/key ID, or exploits a verifier that accepts either half. | Exact `m2pqc1` protected header; key ID bound to both public keys; explicit domain separation and ML-DSA context; mandatory AND combiner with no fallback. | Classical-only, PQC-only, altered either signature, wrong mode/algorithm/key ID, and false PQC verification all fail in executable tests. |
| T28 | A local attacker reads persistent vault files or tampers with wrapped seed state to recover/replace ML-DSA key material. | Non-exportable Ed25519/AES SoftHSM objects; AES-256-GCM with fresh nonce and public-key-bound AAD; owner-only state; initialization without overwrite; no seed in arguments/stdout/logs. | Ciphertext/public-state tampering fails before token output; reinitialization cannot overwrite; real integration scans every persisted artifact for an observed raw seed. Memory scraping and malicious SoftHSM remain outside this control. |
| T29 | Malformed token JSON, encodings, claims, issuer/audience, or timestamps bypass verification or exhaust parsers. | Bounded five-part input; canonical JSON and base64url; duplicate-member rejection; exact claims; explicit issuer/audience/time policy; bounded provider stdin/stdout. | Duplicate/noncanonical JSON, malformed encodings, oversized tokens, wrong contexts, expired/future tokens, and invalid windows are rejected. |
| T30 | A stolen valid hybrid bearer token is replayed concurrently, after restart, or after an uncertain verification response. | Authenticated `token-verifier`; globally unique `jti` and token digest; atomic active-to-consumed update; persistent SQLite/PostgreSQL state; introspection for reconciliation. | Eight concurrent requests yield one success and seven `TOKEN_REPLAYED`; restart preserves consumption; public-only verification is never represented as replay safe. |
| T31 | Verification races revocation or a caller revokes/consumes another tenant's token. | Server-assigned verifier/revoker roles; tenant predicates on every lookup/update; `If-Match` version; serialized conditional transitions. | Verify/revoke has one linearizable winner; cross-tenant verify/introspect/revoke returns 404; stale or unauthorized revocation fails without state change. |
| T32 | Bearer tokens or lifecycle metadata leak through persistence, audit, logs, or error responses. | Domain-separated SHA-256 token digest only; no raw-token database column; response-only issuance; sanitized request logs/errors; redacted lifecycle audit. | Database and audit scans find no bearer token; malformed/corrupt state fails closed without echoing request bodies or credentials. |

## 4. Abuse cases that must never be accepted

The production acceptance suite must demonstrate all of the following:

- A valid CI identity cannot obtain a production signature solely by changing `environment` in JSON.
- Two approvers cannot approve different versions of the same request and have both approvals count.
- The requester cannot satisfy a two-person control by using a service account as the second human.
- A caller cannot select an arbitrary HSM key handle or hidden classical fallback profile.
- A valid signature over the wrong artifact cannot yield a successful verification receipt.
- A completed response cannot exist without all evidence required by the selected profile.
- A cross-tenant request cannot discover whether the target resource exists through timing, error detail, receipt lookup, or audit search.
- A revoked certificate cannot regain valid status after database restore or cache expiry.
- An old valid idempotency key cannot authorize a new artifact, approver, environment, or algorithm.
- Root-key operations cannot be reached through an online certificate, signing, admin, or recovery API.
- Development software keys cannot be promoted by changing an environment label alone.
- A classical-only token, a PQC-only token, or a token with only one valid signature cannot satisfy the hybrid verifier.
- Public-only verification cannot require or disclose the SoftHSM PIN, wrapped state, ML-DSA seed, or private keys.
- Altered wrapped-seed ciphertext or public-key-bound authentication data cannot produce a token.
- Two concurrent HTTP verification requests cannot both consume the same token, including after a service restart.
- A revoked token cannot be consumed; a cross-tenant verifier or revoker cannot discover or alter its lifecycle record.
- Raw bearer tokens cannot appear in lifecycle tables, audit payloads, routine request logs, or problem responses.

## 5. Compromise and recovery procedures

### Operational signing key suspected compromise

1. Freeze the affected key/profile through an emergency control that does not require deleting evidence.
2. Preserve HSM, API, policy, CI, artifact, and transparency records under incident chain of custody.
3. Identify every operation within the compromise window using key identifier, HSM audit, and transparency inclusion.
4. Revoke associated certificates where applicable and notify artifact distribution/verification systems.
5. Establish a replacement key in a separate controlled ceremony; simulate and approve the new profile.
6. Re-sign only artifacts whose provenance and integrity are independently re-established; never bulk-sign blindly.
7. Rotate dependent credentials, investigate root cause, and complete external review before reopening the profile.

### Issuing CA compromise

Freeze issuance, invoke PKI incident command, revoke the issuing CA through the offline process, publish fresh revocation information, inventory issued certificates, establish a replacement issuing CA, re-enroll affected relying parties, and execute the pre-approved trust-chain communication plan. Root replacement is a separate, more severe exercise.

### Transparency fork or witness disagreement

Preserve both checkpoint sets, quarantine the log, stop profiles requiring that checkpoint family, alert witnesses and operators, reconstruct from immutable evidence only after the fork is understood, and publish a verifiable incident record. Never discard one fork merely because it is inconvenient.

### Database or region loss

Recover into the designated clean environment, verify backup provenance and transparency consistency, reconcile in-flight HSM operations before retry, reapply monotonic revocation/policy state, run cross-tenant and authorization checks, and only then restore write traffic. A successful database restore alone is not service recovery.

## 6. Implemented local boundaries and remaining exposure

The release candidate has executable controls for exact-request signing, dual approval, signed policy verification, OCI digest resolution, S3 Object Lock evidence, a separately deployed TLS 1.3/mTLS verifier, proof-of-possession certificate enrollment, new-key renewal, and cumulative numbered CRL publication. The fake-backend and in-process tests exercise adversarial cases, but they do not establish the security semantics of a real registry, cloud provider, HSM, identity edge, database topology, or organizational witness.

Current cryptographic limits are explicit: development software keys are Ed25519 and are neither PQC nor HSM-equivalent. The authenticated token HTTP service now combines real SoftHSM Ed25519 objects and software ML-DSA-65 operations with persistent single-use consumption, tenant-scoped revocation, introspection, and digest-only lifecycle storage. Public-key-only CLI verification remains reusable and is not replay safe. The ML-DSA seed is AES-GCM-wrapped at rest and plaintext in local process memory during signing; SoftHSM is not a physical HSM and this is not hardware-sealed PQC custody. Automatic token-key rotation remains absent, development HTTP identities are static, and production SoftHSM use requires an explicit software-custody configuration gate rather than implying approval. X.509 supports only selected Ed25519, RSA-SHA256, and ECDSA-SHA256 profiles; no ML-DSA/SLH-DSA certificate interoperability is claimed. Provenance still uses the declared local in-toto-style test envelope. ACME, cert-manager, OCSP, public CA trust, routine scheduled CRL regeneration, and production image/SBOM/admission evidence are absent. These are blocked qualification scope, not implicit capabilities.

The independently deployable verifier removes signer self-verification from the production workflow, but independent administration and failure-domain separation still require deployment evidence. Local immutable-name files are not compliance-grade immutable storage. Object Lock versioning, compliance retention, object versions, and hashes are required by the adapter, while IAM, KMS, bucket policy, legal retention, provider consistency, and restore behavior remain unqualified.

## 7. Residual risks requiring explicit acceptance

- Correctness and side-channel resistance of the selected HSM/provider implementation.
- Fake OCI/Object Lock backends may differ from target registry/cloud semantics, IAM, KMS, consistency, throttling, redirects, retention, and recovery.
- Limited real-world interoperability of emerging PQC certificate and composite profiles; the local X.509 implementation is classical-only.
- Trust placed in CI builders and provenance signers.
- Operational feasibility of two-person controls during emergencies.
- Witness independence when all witnesses are operated by one organization.
- Denial of service against HSM capacity and revocation infrastructure.
- Security of verifier firmware or clients that cannot yet authenticate PQC artifacts.

Each residual risk needs an owner, detection method, tested response, and written acceptance before production.
