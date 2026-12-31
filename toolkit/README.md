# M2PQC Exposure Toolkit

A local-first Node.js/TypeScript CLI for discovering cryptographic exposure, ranking migration work, and producing redacted CI artifacts. It combines the pinned CSNP CryptoScan engine with M2PQC supplemental analysis; it is not a runtime scanner, compliance attestation, or proof that an inventory is complete.

## What it adds

- Generic service API-key and common-token discovery with fail-closed redaction checks before files are written.
- JWT RSA/ECDSA signature-purpose classification and AES-ECB detection.
- Review cues for ML-DSA token/cookie transport size, without assuming a cookie contains a PQC token.
- Resolved npm dependency evidence from `package-lock.json`, including transitive cryptographic packages.
- Environment, service criticality, data lifetime, owner, priority, and stable finding IDs.
- Baseline comparisons: new, existing, and resolved findings.
- Offline CycloneDX 1.6 CBOM validation, SARIF 2.1.0, JSON, and a prioritized remediation plan.
- Provider-backed crypto agility with explicit FIPS 203 ML-KEM, FIPS 204 ML-DSA, and FIPS 205 SLH-DSA profiles, bound application operations, tamper tests, and source-evidence migration plans.
- Offline NIST known-answer qualification, independent two-way interoperability tests, reproducible pinned vectors, and owner-only evidence artifacts.
- A local report viewer in `../app` at `/toolkit`; the viewer never performs scans or uploads reports.

## Requirements

- Node.js 20 or newer for discovery, validation, and migration planning.
- Node.js 24.7 or newer with an OpenSSL provider supporting ML-KEM, ML-DSA, and SLH-DSA for provider-backed agility operations. **Node.js 26.15.1 LTS with OpenSSL 3.5.10 is the qualified release runtime.** The provider is checked at runtime; missing support fails with `PROVIDER_UNAVAILABLE` and never substitutes a classical algorithm.
- Go 1.23 or newer only when installing the scanner with `npm run setup`.
- macOS, Linux, or another environment able to run the pinned CryptoScan binary.

## Install and run

```bash
cd toolkit
npm ci
npm run setup
npm run build
node dist/cli.js scan /path/to/your/project --out m2pqc-results
```

`npm run setup` builds the vendored `github.com/csnp/cryptoscan` v1.4.0 source into the local `bin/` directory. The M2PQC build is identified as `v1.4.0+m2pqc.unicode-context.1` and includes a bounds fix for Unicode case-fold offsets in URL/path and identifier context checks. You can instead pass `--scanner /path/to/cryptoscan`. No source tree or report is sent to a service by this toolkit.

When `--out` is inside the scan target, that artifact directory is automatically excluded from both scanning passes so existing reports cannot feed findings into later scans. The output directory cannot be the target itself. Scanner stdout is streamed through an owner-only temporary file rather than a fixed subprocess buffer. The default safety limits are 512 MiB per scanner output and 15 minutes per scanner pass; set `M2PQC_SCANNER_MAX_OUTPUT_BYTES` or `M2PQC_SCANNER_TIMEOUT_MS` to deliberate positive-integer overrides after narrowing exclusions.

Unreadable directories, file metadata, and file contents no longer abort the supplemental walk. Each skipped path is counted and a bounded list of examples is disclosed in `coverage.limitations`; a completed report must therefore be interpreted with those coverage gaps. Prefer scanning the application repository rather than an entire home directory.

Try the intentionally vulnerable synthetic application:

```bash
npm run demo
npm run validate:demo
```

The demo uses fake, non-usable credentials. The `--demo` flag labels the report; it does not replace scanning with fabricated findings. The demo script disables severity-based failure so the artifacts can be explored.

## Crypto agility: FIPS 203, 204, and 205

The agility API binds each application operation to an explicit standardized profile. Switching profiles changes the algorithm at the same operation boundary; it does not silently rewrite source, reuse an incompatible key, convert a classical private key, or cut over production traffic.

The catalog contains all 18 standardized parameter-set profiles:

- **FIPS 203:** `ml-kem-512`, `ml-kem-768`, and `ml-kem-1024` for key encapsulation. ML-KEM-768 is the default target.
- **FIPS 204:** `ml-dsa-44`, `ml-dsa-65`, and `ml-dsa-87` for signatures. ML-DSA-65 is the default target.
- **FIPS 205:** all 12 `slh-dsa-{sha2|shake}-{128|192|256}{s|f}` variants as alternative signature profiles. SLH-DSA is not combined with ML-DSA in an invented hybrid encoding.

Inspect the catalog and exercise the default targets:

```bash
n--jsob
node dist/cli.js agility profiles --json
node dist/cli.js agility self-test
node dist/cli.js agility self-test --profile ml-kem-1024 ml-dsa-87 slh-dsa-shake-256f
```

Create a migration plan from a scan report and self-test the selected targets. Reports up to 512 MiB are accepted by default; set `M2PQC_MAX_REPORT_BYTES` to a deliberate positive-integer byte limit when needed. Planning parses the report in memory, so narrow very broad scans to the application or service being migrated when practical.

```bash
node dist/cli.js agility plan m2pqc-results/report.json --out m2pqc-agility \
  --kem ml-kem-768 \
  --signature ml-dsa-65 \
  --backup-signature slh-dsa-sha2-128s
```

This writes owner-only (`0600`) `agility-plan.json` and `agility-self-test.json` files. RSA/EC/EdDSA signature uses map to the selected ML-DSA target with an SLH-DSA alternative. Classified RSA key-establishment uses map to ML-KEM. Mixed dependencies and unknown-purpose findings remain manual-review items. Existing source is never modified.

**ML-KEM is not a drop-in replacement for arbitrary RSA encryption calls.** A real migration requires a reviewed protocol using ML-KEM, an appropriate KDF, and AEAD, with session re-establishment or data re-encryption, authenticated ciphertext handling, rollback policy, and qualification of both communicating parties. Similarly, signature migration requires new keys, new signatures, explicit domain separation, and actual relying-party support. Side-by-side classical and PQC verification may be used only in an approved migration window; silent fallback is prohibited.

### Programmatic agility

```ts
import {
  createKemOperations,
  createSignatureOperations,
} from './dist/index.js'

const signatures = createSignatureOperations('ml-dsa-65')
const signingKeys = signatures.generateKeyPair()
const message = Buffer.from('release-manifest:v42', 'utf8')
const context = Buffer.from('payments-release-v1', 'utf8')
const signature = signatures.sign(signingKeys.privateKey, message, context)
const valid = signatures.verify(signingKeys.publicKey, message, signature, context)

// Changing this explicit profile preserves the operation structure, but requires
// newly generated keys and a separately qualified relying-party migration.
const higherSecuritySignatures = createSignatureOperations('ml-dsa-87')

const kem = createKemOperations('ml-kem-768')
const recipientKeys = kem.generateKeyPair()
const encapsulated = kem.encapsulate(recipientKeys.publicKey)
const opened = kem.decapsulate(recipientKeys.privateKey, encapsulated.ciphertext)
// Feed the shared secret only into the reviewed KDF/AEAD protocol, then zeroize
// both copies. Do not treat the KEM ciphertext as an encrypted application message.
encapsulated.sharedSecret.fill(0)
opened.fill(0)
```

Keys are bound to their exact profile: an ML-DSA-65 key cannot be used as ML-DSA-44 or ML-DSA-87. Signature operations accept a context of up to 255 bytes for domain separation. KEM decapsulation preserves standardized implicit-rejection behavior; altered ciphertext produces a different secret rather than a classical fallback.

The built-in `OpenSslPqcProvider` uses Node.js software `KeyObject` keys. Generated keys and secrets are **not HSM-backed**, and provider support is **not a CMVP validation claim**. Self-tests generate ephemeral keys and report only sizes and pass/fail evidence; private keys and shared secrets are not exported into artifacts. They are not NIST known-answer tests, cross-implementation test vectors, protocol interoperability evidence, relying-party qualification, or production approval. Use the separate qualification commands below for known-answer and cross-implementation evidence. Production deployment still requires a separately qualified cryptographic provider, approved key-custody boundary, protocol review, relying-party interoperability tests, and controlled rollout.

## Offline qualification and interoperability

The qualification layer tests the actual Node.js/OpenSSL provider against a reproducible selection of official NIST ACVP-Server vectors, then checks primitive interoperability in both directions against the independent `@noble/post-quantum` 0.8.1 implementation. Noble is pinned as a **development-only test oracle**, not shipped as a production provider.

```bash
# Build and run both suites; write all three evidence artifacts.
npm run qualify

# Or run the commands separately after npm run build.
node dist/cli.js qualify kat --out qualification/output
node dist/cli.js qualify interoperability --out qualification/output
node dist/cli.js qualify all --out qualification/output
```

Run the complete blocking release gate with:

```bash
npm run ci
```

This reproduces the pinned vectors, runs both qualification suites, executes all regression tests, and audits production dependencies. The repository workflow `.github/workflows/qualification.yml` uses the qualified Node.js 26.15.1 LTS runtime, uploads the three evidence artifacts, synchronizes them into the app, and fails before the app build if qualification fails. Require the workflow's `qualification` check in branch protection or call the reusable workflow from a release workflow; a local YAML file alone cannot change repository hosting settings.

### Manual qualified release

Run the **Manual qualified release** workflow (`.github/workflows/release.yml`). Its packaging job cannot start until the reusable `qualification` job passes. It then retrieves evidence from that exact run, rebuilds the same commit, verifies that the app evidence is identical to the toolkit evidence, and uploads a release artifact containing:

- An installable `m2pqc-exposure-toolkit-<version>.tgz` package with built CLI files.
- A static `m2pqc-app-<version>.tar.gz` production app archive.
- The three qualification JSON reports and a release manifest.
- `SHA256SUMS` covering every packaged file.

The workflow packages but does not publish a website, create a Git tag, or create a public GitHub release. To run the same packaging locally after a passing gate and both builds:

```bash
node scripts/prepare-release.mjs
```

Local packages are written to `release/m2pqc-<version>/`. Packaging enforces Node.js 26.15.1 LTS, matching toolkit/app versions, passing evidence counts, secret-free evidence fields, and checksum read-back. The synthetic application's intentionally fake credentials and key remain test fixtures, not live credentials.

The offline known-answer suite executes **153 selected cases**:

- 18 deterministic key-generation cases covering every ML-KEM, ML-DSA, and SLH-DSA profile.
- 105 ML-KEM decapsulation cases with exact shared-secret comparison.
- 30 external, pure signature-verification cases: 15 valid signatures accepted and 15 invalid cases rejected.
- ML-KEM key-generation, ML-DSA key-generation/signature-verification sources have `isSample=false`; ML-KEM encapsulation/decapsulation and SLH-DSA key-generation/signature-verification sources have `isSample=true`. Each case and source projection preserves this distinction.

The default interoperability matrix covers **eight profiles and 16 two-way operations**: all three ML-KEM profiles, all three ML-DSA profiles, `slh-dsa-sha2-128s`, and `slh-dsa-shake-128f`. It verifies exact public-key agreement, OpenSSL-to-Noble and Noble-to-OpenSSL operation, and wrong-context signature rejection. Select an explicit matrix with `--profile <profile...>`.

The pinned bundle is `qualification/vectors/nist-acvp.json` from NIST ACVP-Server release `v1.1.0.42`, commit `15c0f3deeefbfa8cb6cd32a99e1ca3b738c66bf0`. Its content SHA-256 is `423b0aac947d32288013577715754c8cc68c36eda69455c02436c31afb96f368`. `npm run vectors:check` downloads the pinned upstream projections and requires byte-for-byte reproduction; normal qualification runs are offline and verify the bundle digest before executing.

`qualify all` writes owner-only (`0600`) `nist-kat.json`, `interoperability.json`, and `qualification-summary.json`. Reports contain public keys only as sizes or comparisons, not private keys, seeds, or shared-secret values. The summary explicitly records no production approval, no CMVP validation claim, and no HSM key-custody claim.

This is **selected offline ACVP evidence**, not exhaustive ACVP testing, an ACVTS validation certificate, protocol qualification, or production approval. Sixty ML-KEM key-check cases are excluded because they are not shared-secret known-answer cases. ML-KEM encapsulation vectors are exercised through decapsulation because the Node.js API does not accept deterministic encapsulation randomness; deterministic encapsulation is therefore not claimed. Hedged signature generation is not compared byte-for-byte. Noble 0.8.1 states that it has not been independently audited; no constant-time or CMVP claim is made for it.

## Configuration

Place `.m2pqc.json` in the scan target or pass `--config`:

```json
{
  "service": "payments",
  "owner": "identity-team@example.com",
  "environment": "nonprod",
  "criticality": "high",
  "dataLifetimeYears": 12,
  "exclude": ["generated/**"],
  "contexts": [
    {
      "pattern": "src/payments/**",
      "environment": "production",
      "criticality": "critical",
      "owner": "payments-security@example.com",
      "dataLifetimeYears": 20
    }
  ]
}
```

Path contexts use minimatch patterns. Explicit CLI context flags override configured values. When no environment is configured, directory and filename cues distinguish production, non-production, and test paths. Keep owners current: findings default to `Unassigned owner` otherwise.

Useful scan options:

```text
--out <directory>              Artifact directory (default: m2pqc-results)
--baseline <report.json>       Previous M2PQC report for comparison
--service <name>               Default service label
--owner <owner>                Default remediation owner
--environment <environment>    production, nonprod, test, or unknown
--criticality <criticality>    critical, high, medium, low, or unknown
--data-lifetime-years <years>  Required confidentiality or trust lifetime
--fail-on <severity>           info, low, medium, high, critical, or none
```

The default gate is `--fail-on critical`: a critical finding exits with status 1 after writing valid artifacts. This makes the CLI suitable for CI while preserving the evidence needed for triage.

## Artifacts

All files are written with mode `0600`:

- `report.json` — normalized findings, context, scoring, baseline state, scan statistics, assurance results, and explicit coverage limits.
- `cbom.json` — the engine CBOM enriched with M2PQC findings and properties, validated offline against the bundled official CycloneDX 1.6 schema.
- `findings.sarif` — SARIF 2.1.0 rules, severity, priority, source locations, redacted snippets, and stable partial fingerprints for CI code scanning.
- `remediation.md` — containment, classical fixes, Trust Now / Forge Later migration, review, safe-asset maintenance, and baseline-resolved work.

Credential values are omitted from artifacts. Evidence lines are masked, private-key blocks are replaced with a marker, and export fails before writing if a supplemental credential value survives serialization. Reports retain relative source paths; treat all outputs as sensitive security metadata despite redaction.

Validate any generated CBOM independently:

```bash
node dist/cli.js validate m2pqc-results/cbom.json
```

## Programmatic use

```ts
import { scanProject, validateCbom } from '@m2pqc/exposure-toolkit'

const result = await scanProject({
  target: '/absolute/path/to/project',
  outDir: '/absolute/path/to/results',
  baselinePath: '/optional/previous/report.json',
})

console.log(result.report.summary, validateCbom(result.cbom))
```

This repository is private and not published to npm; import the built local module from `dist/index.js` when consuming it directly.

## Tests

```bash
npm test
npm audit --omit=dev
```

The integration suite scans the synthetic project and covers CBOM validity, redaction across all four scan artifacts, output permissions, JWT/ECB/cookie findings, resolved `@noble/curves` evidence, context precedence, baseline transitions, and SARIF locations. The vendored Go engine suite includes a Unicode case-fold regression that panicked upstream v1.4.0 and now completes without slice-boundary errors. Scanner-process tests cover streamed multi-chunk output, automatic output-directory exclusion, explicit output-limit and timeout failures, nonzero exits, signals, actionable upstream panic diagnostics, malformed JSON, missing executables, permission failures, and CLI `--scanner` handling. The agility suite covers the 18-profile catalog, NIST security categories, real KEM/signature round trips, implicit rejection, tamper and domain-separation failures, representative SLH-DSA variants, key/profile binding, migration planning, CLI behavior, artifact permissions, and secret-free output. The qualification suite covers vector integrity and semantic tampering, all-profile known-answer execution, two-way interoperability, CLI artifacts, owner-only permissions, and development-only oracle dependency scope. Test output is removed after the run.

## Scope and limitations

- Static discovery does not establish runtime reachability, exploitability, compliance, or complete coverage.
- Live cloud, KMS, HSM, network, and container connectors are not implemented.
- Image/OCR extraction is not implemented. Do not put screenshots of credentials into a scan expecting them to be found.
- The supplemental lockfile pass supports `package-lock.json`; other ecosystems depend on CryptoScan's own coverage.
- Credential patterns can miss secrets and can produce false positives. Non-production credentials still require revocation or rotation.
- The PQC cookie check flags review conditions only; it does not prove token contents or browser failure.
- ML-KEM/ML-DSA/SLH-DSA support in source or passing local qualification does not prove an interoperable, production-safe application migration or relying-party deployment.
- Agility self-tests are not NIST known-answer tests; the separate `qualify` command provides selected known-answer and cross-implementation primitive evidence, not exhaustive ACVP/ACVTS validation, protocol qualification, a CMVP validation claim, or HSM-backed key custody.
- CryptoScan v1.4.0 has its own detector limitations, including standalone DSA and unsupported API forms.

See `CREDITS.md` for reused projects and schema licensing.
