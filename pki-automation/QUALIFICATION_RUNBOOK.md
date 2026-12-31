# Qualification Runbook

Use this runbook to turn the local reference implementation into environment-specific evidence. Do not mark a gate `PASS` without retained output from the target environment.

## 1. Establish the release candidate

1. Review `THREAT_MODEL` equivalent controls in `SECURITY_AND_LIMITATIONS.md` and `ARCHITECTURE.md`.
2. Install the exact lockfile with `npm ci` using Node.js 26 or newer.
3. Run:

   ```bash
   npm test
   npm run qualify
   npm audit --omit=dev
   npm pack
   ```

4. Record the tarball SHA-256, Node/OpenSSL versions, target architecture, and review approval.
5. Keep generated private keys out of reports and source control. The qualification runner does not serialize private keys.

## 2. Live ACME qualification — currently unqualified

Use a CA staging environment and domains you control.

1. Confirm CA support for the exact account and CSR algorithms. Do not infer PQC support from local cryptographic success.
2. Store the ACME account key in the approved key store with restricted access, backup, and recovery procedures.
3. Configure DNS-01 or HTTP-01 through an authenticated solver. Use least-privilege credentials and prove cleanup removes only challenge records created by that run.
4. Verify directory URLs, redirects, nonce retry, `Retry-After`, polling limits, authorization failure, CA downtime, and rate-limit behavior.
5. Validate the returned chain, SANs, EKU, SKI/AKI, AIA, validity, and trusted path independently.
6. Test account recovery, replacement, revocation, renewal, and rollback.
7. Repeat against production only after staging evidence and change approval. Retain CA account/order identifiers without exposing credentials.

Required evidence: real order/finalize/retrieval logs, challenge publication and cleanup, CA chain, negative authorization test, renewal, and rollback. Local loopback tests do not satisfy this gate.

## 3. cert-manager qualification — currently unqualified

### Prerequisites

- A dedicated staging cluster and namespaces.
- cert-manager v1.22 or newer for ML-DSA.
- `MLDSAPrivateKeys=true` on **both** the cert-manager controller and webhook, normally with `--feature-gates=MLDSAPrivateKeys=true` through the approved deployment method.
- Confirmed CRD/version compatibility and an approved Kubernetes Secret encryption/key-custody design.

Only SelfSigned and CA issuer flows are included for ML-DSA. ACME ML-DSA and SLH-DSA cert-manager support are not claimed.

### Classical profile

1. Replace example DNS names, email, organization, issuer names, and the Cloudflare Secret reference in `profiles/cert-manager/classical-acme.yaml`.
2. Deliver the DNS credential through the approved secret system; do not embed it in YAML.
3. Run server dry-run and inspect admission output:

   ```bash
   kubectl apply --dry-run=server -f profiles/cert-manager/classical-acme.yaml
   ```

4. Apply only after approval, then inspect `ClusterIssuer`, `Certificate`, `CertificateRequest`, `Order`, `Challenge`, events, and the resulting Secret.
5. Verify DNS cleanup, chain installation, application reload, renewal, key rotation, revocation, and restoration of the prior certificate.

### ML-DSA private-CA profile

1. Create the approved `pki-private` namespace and confirm the feature gates on both components.
2. Run:

   ```bash
   kubectl apply --dry-run=server -f profiles/cert-manager/mldsa-private-ca.yaml
   ```

3. After approval, apply the profile and verify both Certificates become Ready.
4. Parse `mldsa-private-root` and `mldsa-private-service` Secrets. Confirm ML-DSA-65 SPKI/signature OIDs, absent parameters, CA constraints, KeyUsage, SKI/AKI, SANs, validity, and chain signatures.
5. Distribute the private root only to the intended test relying parties. Never add it to a public/system trust store for this qualification.
6. Test actual consumers. A server that parses ML-DSA does not establish browser, Java, Go, load-balancer, service-mesh, or TLS-termination support.
7. Exercise renewal and `rotationPolicy: Always`; verify old and new trust distribution and application reload.
8. Roll back to a separately retained classical issuer/certificate and restore previous trust anchors. Do not delete old Secrets until the rollback is verified.

Required evidence: admission output, controller/webhook flags and versions, Ready resources, parsed Secrets, actual issuance, renewal, consumer interoperability, and rollback. YAML validation alone does not satisfy this gate.

## 4. OCSP qualification — currently unqualified for live production

1. Replace `RevocationStore` with an authoritative persistent source of issued and revoked serials.
2. Establish whether responses are signed directly by the issuer or a delegated responder.
3. For delegated responders, verify issuer signature, validity, `ocspSigning` EKU, responder identity, and `ocspNoCheck`.
4. Require fresh nonces where the deployment relies on replay protection. Verify behavior when a responder omits nonces and define the cache policy accordingly.
5. Test `good`, `revoked`, `unknown` serial, and `unknown` issuer. Unknown must never become `good`.
6. Test stale/future `thisUpdate`, expired `nextUpdate`, wrong CertID, bad signature, wrong responder, unauthorized delegate, malformed DER, wrong content type, oversized body, timeouts, and responder outage.
7. Deploy redundant responders, persistent storage/replication, monitoring, backoff, and disaster recovery. Measure cache hit behavior without extending trust beyond `nextUpdate`.
8. Test relying-party fail-open/fail-closed behavior explicitly; this package cannot set an application's revocation policy.

Required evidence: real CA/responder interoperability, persistent-store reconciliation, HA/failover, load results, monitoring, and relying-party behavior.

## 5. Public trust and CT — currently unqualified

Run an explicit endpoint probe:

```bash
node dist/cli.js public-trust --target https://your-host.example \
  --out qualification/output/public-trust-live.json
```

Confirm native authorization, hostname, TLS protocol/cipher, SAN/EKU, validity, SKI/AKI, AIA, chain, and supported algorithms. Repeat with every intended relying party and TLS terminator.

The probe does not verify SCT signatures, CT log inclusion, or all TLS-delivered SCT forms. Use an independent CT verifier and retain log/inclusion evidence. Do not convert `CT_EVIDENCE_PRESENT_NOT_VERIFIED` into a CT pass.

For PQC certificates, public trust remains unqualified unless the actual public CA, root program, CT ecosystem, and relying parties explicitly support the exact profile. No such support is established by the local matrix.

## 6. HSM/KMS and provider qualification — currently unqualified

1. Select the target HSM/KMS and confirm exact FIPS 204/205 algorithm support, firmware, policy, and validation certificate scope.
2. Implement and review a provider that keeps private key operations inside that boundary. The included Node/OpenSSL provider handles software `KeyObject` keys and is not an HSM integration.
3. Test non-exportability, authentication, authorization, rotation, backup, restore, high availability, audit logs, and failure behavior.
4. Confirm any claimed FIPS 140 validation applies to the exact module, version, platform, and operational mode. Neither Node/OpenSSL use nor Noble verification is a CMVP validation claim.

## 7. Production release decision

A release can be considered only after all applicable gates have retained evidence and approved owners:

- Public ACME issuance and renewal.
- Public OCSP and revocation operations.
- Public TLS and CT verification.
- Kubernetes admission, issuance, Secret parsing, renewal, and rollback.
- HSM/KMS custody where required.
- Relying-party interoperability.
- HA, backup, restore, monitoring, incident response, and rollback.

Until then, retain `productionApproved: false` and the corresponding `UNQUALIFIED` values in `qualification/output/summary.json`.
