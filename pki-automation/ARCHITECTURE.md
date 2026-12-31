# Architecture

`pki-automation` is intentionally separate from the M2PQC control plane and exposure toolkit.

## Trust boundaries

- **ACME / public trust:** RFC 8555 automation and classical Web PKI qualification. Public CA interoperability and issuance remain live-environment gates.
- **cert-manager:** declarative classical ACME resources and alpha ML-DSA private-CA resources. Local YAML validation is not Kubernetes admission, server dry-run, issuance, or consumer interoperability.
- **OCSP:** RFC 6960 basic requests/responses, authorized responder checks, nonces, freshness, and bounded HTTP handling. PQC OCSP has a separate private-trust profile and no public-trust claim.
- **PQC X.509:** pure ML-DSA under FIPS 204/RFC 9881 and pure SLH-DSA under FIPS 205/RFC 9909. Raw keys and signatures use absent AlgorithmIdentifier parameters and an empty signature context. No pre-hash, composite, proprietary hybrid, or classical fallback is emitted.
- **Provider:** Node.js/OpenSSL is the production-boundary candidate; pinned Noble is a development-only independent verifier. Neither constitutes CMVP validation or HSM custody.

## Invariants

1. The inner and outer certificate AlgorithmIdentifier encodings must be identical.
2. Every issued certificate includes critical BasicConstraints and KeyUsage, SKI, and AKI.
3. Issuer identity, validity, CA constraints, keyCertSign, path length, AKI/SKI, and signature are checked independently of signature validity alone.
4. PQC algorithm substitution, parameters, public-key length, signature length, and forbidden KeyUsage bits are rejected.
5. Unknown certificates are never reported as `good` by OCSP; stale, future, wrong-responder, wrong-nonce, and wrong-CertID responses are rejected.
6. ACME accepts HTTPS only outside explicit loopback test mode; there is no TLS verification-disable option.
7. Live public CA, Kubernetes, HSM, CT log, and relying-party tests are reported as unqualified unless explicitly exercised.
8. RSA-SHA1 is verification-only for legacy chain diagnosis. It cannot be generated or issued; public linting rejects it on leaf/intermediate certificates and marks a self-signed legacy root as a warning.
9. RSA SHA-384/SHA-512, ECDSA SHA-384/SHA-512, and P-384/P-521 SPKIs are verification-only external-chain profiles; local issuance remains on the explicit non-`verifyOnly` profiles.
