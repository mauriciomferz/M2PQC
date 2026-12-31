# Credits

## CSNP CryptoScan

- Project: https://github.com/csnp/cryptoscan
- Pinned upstream engine: v1.4.0, commit `11f0e46e4e1d0a5819246eab66f2a8da70d0a8e4`
- M2PQC build: `v1.4.0+m2pqc.unicode-context.1`
- License: Apache License 2.0
- License text: included in `engine/cryptoscan/LICENSE`
- Use: local source, key, certificate, configuration, dependency, and cryptographic discovery; initial CBOM generation.

The vendored source preserves upstream copyright and license notices. M2PQC modified `pkg/analyzer/context.go` on 2026-12-31 so URL/path and identifier checks slice the same lowercased strings from which their byte offsets were calculated. This prevents Unicode case-folding width changes from causing slice-boundary panics. Regression coverage is in `pkg/analyzer/context_unicode_test.go`.

M2PQC invokes the patched CryptoScan as a separate local executable and adds supplemental checks, context scoring, baselines, redaction assurance, validation, SARIF, and remediation artifacts.

## CycloneDX

- Specification: https://cyclonedx.org/specification/overview/
- CBOM capability: https://cyclonedx.org/capabilities/cbom/
- Schema source: https://github.com/CycloneDX/specification/tree/master/schema
- Bundled schemas: `bom-1.6.schema.json`, `jsf-0.82.schema.json`, and `spdx.schema.json`.
- License: Apache License 2.0
- License text: https://github.com/CycloneDX/specification/blob/master/LICENSE

The schemas are bundled so validation does not require network access.

## NIST FIPS standards and ACVP-Server vectors

- FIPS 203, ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
- FIPS 204, ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
- FIPS 205, SLH-DSA: https://csrc.nist.gov/pubs/fips/205/final
- Vector project: https://github.com/usnistgov/ACVP-Server
- Pinned release: `v1.1.0.42`
- Pinned commit: `15c0f3deeefbfa8cb6cd32a99e1ca3b738c66bf0`
- Bundled selection: `qualification/vectors/nist-acvp.json`, content SHA-256 `423b0aac947d32288013577715754c8cc68c36eda69455c02436c31afb96f368`.
- Use: offline known-answer qualification of deterministic public-key generation, ML-KEM decapsulation, and external pure ML-DSA/SLH-DSA signature verification. Source `isSample` status is preserved in the bundle and reports.

The pinned repository has no separate root `LICENSE` or `LICENSE.md` file. Its README contains the following NIST license notice, retained here as required by that notice:

> NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software.
>
> NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.
>
> You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.

License source: https://github.com/usnistgov/ACVP-Server/blob/15c0f3deeefbfa8cb6cd32a99e1ca3b738c66bf0/README.md#license

The JSON projections were selected and repackaged by M2PQC on 2026-12-30: private key-generation outputs were removed where not needed, key-check groups were excluded, and source provenance and sample status were retained.

## Noble post-quantum interoperability oracle

- Project: https://github.com/paulmillr/noble-post-quantum
- Pinned package: `@noble/post-quantum` 0.8.1
- License: MIT
- License text: https://github.com/paulmillr/noble-post-quantum/blob/0.8.1/LICENSE
- Use: development-only independent implementation for two-way ML-KEM, ML-DSA, and SLH-DSA primitive interoperability tests.

Noble is not used as the production provider. The pinned release states that it has not been independently audited; M2PQC makes no constant-time, CMVP, HSM-custody, protocol-qualification, or production-approval claim based on these tests.

## Synthetic fixtures

The synthetic application and its credential strings were created for this toolkit. They are intentionally fake and must never be replaced with live credentials for testing.
