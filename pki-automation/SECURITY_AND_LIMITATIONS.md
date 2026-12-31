# Security Boundaries and Limitations

## Security goals

- Bind each signature operation to the exact selected algorithm and key type; no silent classical fallback.
- Encode pure ML-DSA and SLH-DSA certificates with the RFC 9881/RFC 9909 OIDs, raw keys/signatures, absent parameters, and empty signing context.
- Validate certificate path semantics in addition to signatures: issuer names, validity, CA constraints, KeyUsage, path length, SKI/AKI, and trust anchors.
- Reject malformed DER, unsupported critical extensions in public linting, PQC parameter substitution, wrong key/signature lengths, and signature tampering.
- Require authenticated TLS and same-origin resources for ACME; bound responses, retries, polling, and challenge cleanup.
- Require OCSP CertID, nonce when requested, freshness, authorized responder, and signature checks before accepting status.
- Keep local deterministic evidence separate from live-environment claims.

## Trust domains

### Classical public PKI

The ACME client and classical cert-manager profile target classical public PKI. Live CA support, CT, root-program policy, and relying-party behavior must be qualified independently. The local certificate builder is not a complete CAB Forum Baseline Requirements implementation.

### Experimental private PQC

ML-DSA/SLH-DSA certificates and ML-DSA OCSP responses are private-trust components. Nothing in this package adds a PQC root to browsers or public root programs. cert-manager ML-DSA support is version- and feature-gate-dependent. No composite, pre-hash, HashML-DSA, HashSLH-DSA, or proprietary hybrid certificate format is emitted.

Cross-family issuance is technically possible—for example, an ML-DSA issuer signing a classical public key—when explicitly requested. This is not a hybrid signature and does not make the leaf quantum-safe. Migration policy must evaluate each key and signature separately.

## Key custody

`OpenSslProvider` generates and uses software Node.js `KeyObject` keys. It does not seal keys in a vault, enforce non-exportability, or provide HSM-backed operations. Tests and qualification reports do not serialize private keys. Applications must supply approved key generation, storage, access control, rotation, backup, deletion, and audit controls.

The independent Noble verifier is development-only evidence against a single-provider implementation mistake. It is not a production provider, a certification, or a substitute for interoperability testing.

## Protocol boundaries

### ACME

- HTTP-01 and DNS-01 are hooks, not bundled DNS/webserver credential integrations.
- Only loopback HTTP is available for tests. No option disables HTTPS certificate verification.
- Directory resource origins are pinned to the directory origin. This intentionally excludes cross-origin ACME deployments unless the client policy is changed and reviewed.
- The client limits response bytes, timeout, bad-nonce retries, polls, and retry delay. It does not implement persistent account/order recovery, distributed locking, rate-limit scheduling, or a production challenge database.
- PQC CSR generation is experimental opt-in and does not establish CA acceptance.

### cert-manager

- YAML checks cover local structure and selected policy invariants only.
- They do not replace CRD schema validation, Kubernetes RBAC, admission, server dry-run, controller/webhook feature gates, actual issuance, Secret parsing, renewal, rotation, or rollback.
- Kubernetes Secret protection and encryption at rest are cluster responsibilities, not HSM custody supplied here.

### OCSP

- `RevocationStore` is in-memory and intended for deterministic tests/reference integration.
- Production deployments require an authoritative persistent issuance/revocation source and HA.
- The HTTP server is deliberately small and bounded but is not a complete edge-hardened service. Deploy behind appropriate request-size limits, connection limits, monitoring, and DDoS controls.
- Nonce behavior and caching policy must match the relying party. A cached response remains valid only within the verified freshness interval.
- Accepting `good` is not a substitute for local trust-chain and hostname validation.

### Public trust and CT

- Native live TLS probing always uses certificate and hostname verification. It does not expose a verification-disable switch.
- The custom parser/linter supports the algorithms in `src/algorithms.ts`; a native-valid public chain using another signature/curve profile can remain unqualified by this linter.
- RSA-SHA1 is accepted only to diagnose legacy chains. New SHA-1 key generation/signing/issuance is prohibited. Public linting rejects SHA-1 on leaf/intermediate certificates and reports a warning for a self-signed legacy root.
- Embedded SCT detection is not SCT signature validation or log inclusion proof. TLS-extension and OCSP-carried SCT collection are not implemented.
- The linter is not a full Web PKI policy engine or CAB Forum compliance verifier.

## Parser and resource limits

DER input is bounded, indefinite lengths and non-canonical lengths are rejected, trailing data is rejected, and supported structures are checked. ACME and OCSP HTTP paths bound bodies and timeouts. Live TLS probes bound handshake time, chain count, and chain bytes.

These limits reduce exposure but do not replace fuzzing, independent security review, sandboxing, network egress policy, connection/concurrency limits, or denial-of-service testing.

## Side channels and cryptographic assurance

No claim is made about constant-time behavior of the complete JavaScript/OpenSSL/Noble stack, memory zeroization, or resistance to local compromise. Key-generation entropy, side-channel resistance, module validation, and operational correctness must be assessed for the actual provider and deployment.

## Required before production approval

- Independent code and cryptographic review.
- Target-platform provider and algorithm qualification.
- Public CA and cert-manager live interoperability where applicable.
- CT cryptographic and log inclusion verification for public trust.
- Persistent, highly available OCSP/revocation operations.
- HSM/KMS provider integration where key custody requires it.
- Relying-party, load, failure-injection, backup/restore, incident-response, and rollback evidence.
