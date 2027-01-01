# M2PQC

[![Release v0.3.0](https://img.shields.io/badge/release-v0.3.1-0E7C7B)](https://github.com/mauriciomferz/M2PQC/releases/tag/v0.3.1)
[![License: Proprietary](https://img.shields.io/badge/license-proprietary-45566A)](LICENSE)

**Migrate to Post Quantum Cryptography.** A local first toolkit that finds the cryptography
quantum computers will break in your own code and configuration, ranks the work, plans the
move to the NIST standards FIPS 203, FIPS 204 and FIPS 205, and proves the result with
auditable evidence.

It is not a new algorithm and not a hosted service. Everything runs on your machine, over
your repositories, with keys and data staying where you choose.

![M2PQC demo: scan a repository, then generate a FIPS 203/204/205 migration plan](assets/demo.gif)

## What is in this repository

| Path | What it is |
| --- | --- |
| `toolkit/` | Exposure scanner and migration planner. Emits a redacted `report.json`, a CycloneDX 1.6 CBOM, SARIF findings and a remediation plan, then qualifies the target primitives. |
| `toolkit/engine/cryptoscan/` | The Go scanning engine (CryptoScan, patched by M2PQC, see `toolkit/CREDITS.md`). |
| `control-plane/` | Python services for signing, receipts, transparency, PQC token vault flows and TLS qualification, with tests and runbooks. |
| `pki-automation/` | PQC X.509, ACME, cert-manager and OCSP automation package (qualified separately). |
| `app/` | Readiness and evidence web app (Vite). |
| `.github/workflows/` | CI for qualification and release packaging. |
| `M2PQC-product-brief.docx` | One page product brief. Regenerate with `create-product-brief.js`. |

## Quick start

Requirements: Node.js 20+, Go 1.22+ (engine only), Python 3.12+ (control plane only).

### 1. Scan a codebase and get a migration plan

```bash
cd toolkit
npm install
npm run setup          # builds the Go engine into bin/
npm run build          # compiles the CLI into dist/
node dist/cli.js scan . --out m2pqc-results
node dist/cli.js agility plan m2pqc-results/report.json --out m2pqc-agility \
  --kem ml-kem-768 --signature ml-dsa-65 --backup-signature slh-dsa-sha2-128s
```

Try it against the intentionally vulnerable demo app first:

```bash
npm run demo           # scans synthetic-app into demo-output/
```

### 2. Run the qualification harness

```bash
cd toolkit
npm run qualify        # NIST known answer vectors + interoperability profiles
npm test               # engine (Go) and CLI (Node) regression suites
```

### 3. Control plane

```bash
cd control-plane
python -m venv .venv
.venv/bin/python -m pip install -e '.[hsm,release]'
PYTHONPATH=src .venv/bin/python -m m2pqc --root . --port 8080
```

See `control-plane/README.md` and `control-plane/QUALIFICATION_RUNBOOK.md` for token
vault, SoftHSM and TLS qualification flows.

### 4. PKI automation

```bash
cd pki-automation
npm install
npm test
npm run qualify
```

### 5. Web app

```bash
cd app
npm install
npm run dev
```

## Evidence, not adjectives

Reproducible from this repository (see the qualification commands above):

- **153** NIST ACVP known answer cases passing (ML-KEM, ML-DSA, SLH-DSA)
- **8** interoperability profiles verified
- **38** Node regression tests plus the full Go engine suite
- **16** primitive operations tested both ways
- **14** release checksums verified for the packaged v0.3.0 release
- Stress test: a 142 MiB scan report with 119,438 findings distilled into 13,679
  migration candidates and a ~12 MiB plan output with locked permissions
- PKI automation package: 45 of 45 tests passing, all 15 PQC profiles qualified

## What M2PQC is not

- Not a quantum computer, a new algorithm, or a "quantum proof switch."
- Not CMVP or FIPS validation or certification. The evidence is reproducible, but
  production approval stays with your auditors.
- Not an HSM or KMS replacement: no key custody and no automatic key rotation.
- Not a runtime guarantee: static discovery does not prove reachability or full
  coverage, and live cloud and KMS connectors are not implemented.
- Not integrated public CA trust: the PKI automation package is qualified separately.

## Status

Local release **v0.3.1**, packaged and checksum verified, not published to any package
registry. Private repository, proprietary license; see `LICENSE`.
