# M2PQC Production Gates

**Status:** proposed acceptance criteria, not achieved capabilities. No gate is marked passed by the local release candidate.

A gate passes only with retained, reviewable evidence from the intended private environment. Existing M2PQC Toolkit and viewer tests validate those earlier deliverables; they are not evidence that this control plane is production ready.

## 1. Gate rules

- `BLOCKED`: required input, implementation, or environment is missing.
- `READY FOR TEST`: implementation and test environment exist, but evidence is incomplete.
- `PASSED`: measured result meets the approved criterion and is linked to an immutable release/evidence record.
- `FAILED`: any criterion fails; production promotion is prohibited until corrected and retested.

No waivers are implicit. A risk acceptance must name the failed criterion, affected scope, compensating controls, expiry, accountable owner, and rollback trigger. Cryptographic correctness, key non-exportability, tenant isolation, no silent downgrade, and root-key isolation are not waivable for production.

## 2. Required inputs before implementation qualification

- HSM vendor, model, firmware, HA topology, PKCS#11/provider versions, exact ML-DSA/SLH-DSA/classical mechanism support, backup model, and certification scope.
- Kubernetes/private-cloud version, failure domains, network policy, storage, secrets, observability, and deployment controls.
- OIDC provider and workload-identity/mTLS issuance design.
- CI platforms, artifact registries, code/firmware/container formats, provenance formats, and distribution paths.
- Verifier and relying-party installed base, including firmware boot ROM/update constraints that cannot be upgraded remotely.
- Certificate uses, enrollment protocols, naming ownership, trust stores, CP/CPS requirements, revocation obligations, and compliance targets.
- Forecast and peak signing/issuance rates, artifact sizes, latency expectations, availability targets, regions, residency, RTO, and RPO.

A selected algorithm is disqualified if any mandatory layer—HSM, provider, encoder, enrollment client, artifact verifier, or relying party—cannot support its standardized form.

## 3. Common production gates

| Gate | Minimum exit criterion | Evidence required |
|---|---|---|
| G01 Scope and ownership | Every service, key, data store, verifier family, runbook, and risk has an accountable owner. | Approved architecture, asset inventory, RACI, data-flow and trust-boundary review. |
| G02 Standardized cryptography | All production profiles use standardized identifiers/encodings and maintained implementations. No proprietary primitive or implicit fallback exists. | Profile catalogue, standard/provider mapping, cryptographic design review. |
| G03 Cryptographic correctness | NIST/provider known-answer tests and at least one independent cross-implementation vector set pass for every enabled algorithm and encoding; negative vectors fail. | Versioned vectors, provider/HSM versions, raw results, independent verification report. |
| G04 Key custody | Offline root is unreachable from online networks; operational keys are generated and used as non-exportable HSM objects; development keys cannot enter production. | Dual-control ceremony records, HSM policy/ACL evidence, export-attempt tests, partition isolation tests. |
| G05 Identity and authorization | OIDC, workload identity, mTLS, role separation, tenant/environment checks, and least privilege pass positive and negative tests. | Authorization matrix, test report, session-revocation test, cross-tenant test results. |
| G06 Request integrity | Server re-hashes artifacts; provenance, exact request hash, expiry, policy generation, and approval binding are enforced. | Substitution, replay, stale approval, changed provenance, and wrong-identity tests. |
| G07 State correctness | Idempotency, optimistic concurrency, duplicate workers, retries, crash reconciliation, cancellation, and expiry produce no unauthorized duplicate key operations. | Model/state tests, fault-injection logs, database/HSM/audit reconciliation. |
| G08 No downgrade | Removed algorithms, old policy bundles, altered profiles, and classical fallback attempts fail closed. | Downgrade/rollback suite and signed policy-promotion evidence. |
| G09 Parser robustness | All external structured inputs have strict size/time limits and pass fuzzing without crash, uncontrolled resource use, or unauthorized key use. | Fuzz corpus, coverage/duration, sanitizer results, resolved findings. |
| G10 Transparency | Inclusion and consistency proofs verify independently; witness thresholds and fork detection work; rewrite/truncation/fork tests quarantine the log. | Independent verifier output, witness records, fork/truncation exercise. |
| G11 Verification receipts | A separate verifier recomputes and validates every required property; wrong artifacts, stale evidence, and signer self-checks cannot produce fresh successful receipts. | Receipt interoperability tests and negative verification suite. |
| G12 Supply chain | Release images are signed, SBOMs are complete, dependencies pinned/scanned, provenance validated, and admission rejects unapproved images. | SBOM, signatures, provenance, vulnerability disposition, admission tests. |
| G13 Observability and privacy | Request/workflow/HSM/log evidence correlates without secrets or private keys; alerts have owners and tested responses. | Dashboards/alert tests, log-redaction scan, retention and access review. |
| G14 External review | Independent cryptographic architecture review and penetration test complete; critical/high findings resolved or explicitly blocking. | Reports, remediation commits, retest evidence. |
| G15 Operability | On-call, incident, key rotation, revocation, witness fork, HSM failover, backup/restore, and root/issuing-CA compromise runbooks are exercised. | Timestamped exercises, observed gaps, remediation and rerun evidence. |

## 4. Signing-gateway gates

| Gate | Minimum exit criterion |
|---|---|
| S01 Format interoperability | Every enabled CMS/COSE/raw/container/firmware profile verifies with the actual production verifier versions, including failure behavior for unknown algorithms. |
| S02 Provenance | Signed provenance validates builder, source, build definition, artifact digest, environment, and expiry; missing or mismatched provenance fails under production policy. |
| S03 Dual control | Required requester/approver separation and two-person thresholds hold across retries, request edits, policy changes, and service-account misuse. |
| S04 Independent verification | The verifier has no signing permission and independently resolves/re-hashes the artifact and validates the signature and binding. |
| S05 Rollout and rollback | Canary cohorts and verifier-specific rollback are tested; rollback never silently enables a weaker algorithm. |
| S06 Firmware safety | Boot/update verifiers accept the selected signature and size; anti-rollback, recovery image, failed-update, and power-loss behavior are tested on representative hardware. |
| S07 Key rotation | Scheduled and emergency rotation preserve verification of old artifacts while preventing unauthorized new use of retired keys. |

## 5. Certificate-service gates

Certificate production remains blocked until signing/control-plane gates relevant to shared components pass **and** all applicable gates below pass.

| Gate | Minimum exit criterion |
|---|---|
| C01 Standards interoperability | ML-DSA X.509 identifiers conform to RFC 9881; any composite profile conforms to RFC 10073 and is separately approved. Cross-provider generation/parsing/validation passes. |
| C02 Relying-party matrix | Every intended client, server, proxy, firmware agent, library, trust store, and protocol version passes chain build, validation, expiry, unknown-algorithm, size, and failure tests. |
| C03 Enrollment | Each enrollment path authenticates every SAN and proves private-key possession. ACME/cert-manager support is claimed only for explicitly tested issuer and algorithm combinations. |
| C04 Chain strategy | Parallel classical/PQC chains or composite chains are explicitly profiled; canary and rollback behavior is measured. “Hybrid” is never a compatibility assumption. |
| C05 Renewal | Automated renewal rotates keys by default, handles overlap/expiry, avoids duplicate issuance, and preserves ownership and audit continuity. |
| C06 Revocation | Revocation propagates to all CRL/OCSP paths within the approved freshness target; outage, stale response, and restoration behavior pass. |
| C07 CA constraints | Issuing-CA usages, path length, lifetime, environment and tenant scope are technically constrained and verified with malicious-request tests. |
| C08 CP/CPS and compliance | CP/CPS, certificate profiles, retention, incident obligations, audit, and compliance mapping are approved by the accountable PKI/security owners. |

## 6. Resilience and measurable service targets

The following are **initial proposed targets**, to be confirmed or tightened before implementation. They are not current measurements or commitments.

| Area | Proposed target and pass condition |
|---|---|
| Capacity | Sustain at least 2× approved forecast peak for 60 minutes with zero unauthorized/duplicate key operations and latency within the approved SLO. |
| Soak | Run 24 hours at representative production mix, including renewal/revocation and transparency witnessing, with no unbounded queue, memory, connection, or storage growth. |
| Availability | Proposed monthly control-plane availability target: 99.95%, excluding only pre-agreed maintenance; any security fail-open is an incident regardless of numeric availability. |
| Latency | p95/p99 budgets must be set per operation and artifact-size class after HSM benchmarking; report HSM time separately from queue and artifact resolution time. |
| HSM failover | No key export, unauthorized duplicate operation, corrupted state, or silent algorithm substitution during failover/partition tests; completed operations reconcile exactly once. |
| Database recovery | Proposed metadata RPO ≤ 5 minutes and service RTO ≤ 60 minutes for the approved regional-loss scenario, demonstrated by a full restore and reconciliation exercise. |
| Offline root recovery | Proposed recovery exercise RTO ≤ 4 hours from authorized ceremony start; all shares, clean-room steps, and chain validation demonstrated. |
| Revocation freshness | Proposed 95% publication within 5 minutes and 100% within 15 minutes under normal operation; outage behavior and emergency target require explicit CP/CPS approval. |
| Chaos | Zone loss, HSM node loss, network partition, clock skew, registry outage, witness loss, object-store outage, and database failover preserve fail-closed behavior and evidence consistency. |
| Recovery correctness | Restores never resurrect revoked certificates/keys, deleted approvals, superseded policy, or unwitnessed state as authoritative. |

Performance graphs without correctness and reconciliation evidence do not pass these gates.

## 7. Phased promotion checklist

### Non-production signing pilot

- G01–G13 and S01–S05 applicable to the selected single format and CI system.
- Development profile visibly labeled; non-production HSM partition and trust domain.
- No production artifact or production verifier depends on the output until promotion.

### Limited production signing

- All common gates and S01–S07 for the enabled scope.
- External review, signed release, on-call, backup, failover, rollback, and key-compromise exercises complete.
- Explicit list of authorized repositories, artifact types, verifier cohorts, and HSM keys; everything else denied.

### Certificate interoperability pilot

- C01–C05 and C07 in an isolated test trust domain.
- Real relying-party matrix and digital-twin simulation agree; disagreements block rollout.
- No public trust or broad production enrollment implied by the pilot.

### Production certificate lifecycle

- All applicable common and certificate gates, including C06 and C08.
- Revocation, issuing-CA compromise, trust-chain replacement, and root recovery exercised.
- Expansion beyond tested profiles or relying parties requires requalification.

## 8. Evidence register

For each release, retain an immutable evidence index containing:

- Git/source revision, signed image digests, SBOM and build provenance.
- HSM/provider/firmware/database/platform versions and configuration hashes.
- Policy bundle, cryptographic profile, and verifier-matrix versions.
- Test commands, environment identity, raw results, timestamps, and reviewer approvals.
- Performance, soak, chaos, failover, recovery, and revocation measurements.
- External review findings and retests.
- Approved scope, residual risks, exceptions with expiry, and rollback criteria.

Only after this evidence exists may a specifically scoped release be described as production approved. The architecture itself must be described as proposed until then.
