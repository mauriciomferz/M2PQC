# M2PQC exposure remediation plan

**Service:** payments-demo  
**Default owner:** identity-team@example.test  
**Scanned:** 2026-12-29T20:21:36.091Z  
**Evidence handling:** Credential values are redacted and omitted from all artifacts.

## Posture

- 3 exposed credential finding(s)
- 10 critical and 0 high finding(s)
- 4 quantum-vulnerable finding(s)
- 21 new and 0 resolved finding(s) against the supplied baseline
- CycloneDX 1.6 validation: **passed**

## 1. Contain immediately

Rotate exposed credentials before starting a long-term PQC migration. Review usage logs, remove secrets from source and history, and confirm replacement credentials are stored only in the approved secrets manager.

| Severity | Priority | Finding | Location | Owner | Required action |
|---|---:|---|---|---|---|
| CRITICAL | 100 | Exposed service API credential | src/auth.ts:13 | platform-security@example.test | Revoke or rotate the credential, remove it from source and history, move it to an approved secrets manager, and review recent usage for misuse. |
| CRITICAL | 100 | Certificate Validation Bypass | src/legacy.py:7 | platform-security@example.test | Enable certificate validation immediately. Use proper CA certificates for verification. |
| CRITICAL | 94 | SHA-1 Hash Function | src/auth.ts:9 | platform-security@example.test | Replace with SHA-256 or SHA-3. |
| CRITICAL | 92 | Exposed service API credential | config/nonprod.env:1 | identity-team@example.test | Revoke or rotate the credential, remove it from source and history, move it to an approved secrets manager, and review recent usage for misuse. |
| CRITICAL | 92 | Private Key Header | keys/service.key:1 | identity-team@example.test | Remove private keys from source code. Use secure key management (HSM, vault). |


## 2. Fix classical cryptographic weaknesses

| Severity | Priority | Finding | Location | Owner | Required action |
|---|---:|---|---|---|---|
| MEDIUM | 49 | Hardcoded Key Size | src/legacy.py:5 | platform-security@example.test | Ensure key sizes meet current requirements. Use configuration for flexibility. |


## 3. Plan Trust Now, Forge Later migration

Prioritize long-lived signatures, authentication trust, firmware or release signing, and key establishment. Assign each item to an owner and test relying-party interoperability before cutover.

| Severity | Priority | Finding | Location | Owner | Required action |
|---|---:|---|---|---|---|
| CRITICAL | 94 | RSA Algorithm | src/legacy.py:1 | platform-security@example.test | Migrate to ML-KEM (FIPS 203) for key encapsulation or use hybrid RSA + ML-KEM during transition. |
| CRITICAL | 94 | RSA Algorithm | src/legacy.py:5 | platform-security@example.test | Migrate to ML-KEM (FIPS 203) for key encapsulation or use hybrid RSA + ML-KEM during transition. |
| CRITICAL | 92 | JWT protected by an RSA signature | src/auth.ts:5 | platform-security@example.test | Plan token-signature migration to ML-DSA or a hybrid approach. Measure token size and verifier interoperability before changing production issuers. |
| MEDIUM | 45 | Crypto Library Dependency | package.json:1 | identity-team@example.test | Plan migration to a PQC-capable library or enable hybrid mode when available. |


## 4. Review and validate

| Severity | Priority | Finding | Location | Owner | Required action |
|---|---:|---|---|---|---|
| CRITICAL | 99 | AES used in ECB mode | src/legacy.py:6 | platform-security@example.test | Replace ECB with an authenticated encryption mode such as AES-GCM, using unique nonces and a reviewed key-management design. |
| CRITICAL | 92 | Review PQC token transport size | src/auth.ts:17 | platform-security@example.test | Measure the complete signed token and header size. Prefer reference-based sessions for cookies or explicitly validated header limits; test browsers, proxies, and ingress tiers. |
| LOW | 34 | Resolved cryptographic dependency: jsonwebtoken | package-lock.json:6 | identity-team@example.test | Map signing, verification, encryption, and key-establishment paths through this dependency and check for PQC-capable versions or wrappers. |
| LOW | 34 | Resolved cryptographic dependency: jose | package-lock.json:7 | identity-team@example.test | Map signing, verification, encryption, and key-establishment paths through this dependency and check for PQC-capable versions or wrappers. |
| LOW | 34 | Resolved cryptographic dependency: elliptic | package-lock.json:8 | identity-team@example.test | Map signing, verification, encryption, and key-establishment paths through this dependency and check for PQC-capable versions or wrappers. |
| LOW | 29 | AES Algorithm | src/legacy.py:2 | platform-security@example.test | Use AES-256 for quantum resistance. Avoid AES-ECB mode. |
| LOW | 29 | AES Algorithm | src/legacy.py:6 | platform-security@example.test | Use AES-256 for quantum resistance. Avoid AES-ECB mode. |
| LOW | 15 | Python Crypto Import | src/legacy.py:1 | platform-security@example.test | Audit crypto operations in this file for quantum vulnerability. |
| LOW | 15 | Python Crypto Import | src/legacy.py:2 | platform-security@example.test | Audit crypto operations in this file for quantum vulnerability. |


## 5. Maintain quantum-safe assets

| Severity | Priority | Finding | Location | Owner | Required action |
|---|---:|---|---|---|---|
| INFO | 12 | ML-DSA Digital Signature | src/auth.ts:16 | platform-security@example.test | ML-DSA is NIST-approved and quantum-safe. Recommended for digital signatures. |
| INFO | 12 | ML-KEM Key Encapsulation | src/legacy.py:8 | platform-security@example.test | ML-KEM is NIST-approved and quantum-safe. Recommended for key exchange. |


## Resolved since baseline

_No baseline was supplied or no findings were resolved._

## Coverage limits

- Static source discovery does not prove runtime reachability or enumerate unmanaged KMS/HSM assets.
- CryptoScan v1.4.0 does not detect standalone DSA; compound identifiers and unsupported APIs can be missed.
- The supplemental resolved-dependency pass currently covers package-lock.json; other lockfiles remain engine-dependent.
- Credential detection is pattern-based. A clean result does not prove that secrets are absent.
- The PQC token-transport check is a review cue, not confirmation that a PQC token is stored in a cookie.
- Image/OCR extraction and live cloud, KMS, network, and container connectors are outside this release.

A scan is discovery evidence, not proof of compliance or complete runtime coverage.
