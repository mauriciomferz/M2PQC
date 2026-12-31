# M2PQC PKI Automation

A separate TypeScript/Node.js component for:

- ACME (RFC 8555) account, order, HTTP-01/DNS-01 challenge, CSR finalization, and certificate retrieval.
- cert-manager classical ACME and private-trust ML-DSA resource profiles.
- OCSP (RFC 6960) requests, direct/delegated responses, verification, HTTP GET/POST, and caching.
- Public-certificate linting and explicit live TLS endpoint qualification.
- Pure ML-DSA X.509 (FIPS 204 / RFC 9881) and pure SLH-DSA X.509 (FIPS 205 / RFC 9909).

This package does **not** claim production approval, public PQC browser trust, CMVP validation, HSM key custody, or live cert-manager/public-CA interoperability. Read `SECURITY_AND_LIMITATIONS.md` and `QUALIFICATION_RUNBOOK.md` before deployment.

## Validated local environment

- macOS arm64
- Node.js `v26.15.1`
- Node's OpenSSL `3.5.10` provider
- `@noble/post-quantum` 0.8.1 as an independent development verifier

The system `/usr/bin/openssl` on this Mac is LibreSSL and is not the PQC provider used by this package. The provider is Node.js crypto and its bundled OpenSSL.

## Install and run locally

From the workspace:

```bash
cd /Users/mauricio_ff/Documents/Kimi/Workspaces/M2PQC/pki-automation
export PATH="/Users/mauricio_ff/Documents/Kimi/Workspaces/M2PQC/.runtime/node-v26.15.1-darwin-arm64/bin:$PATH"
node --version
npm ci
npm test
npm run qualify
npm audit --omit=dev
```

For another machine, install Node.js 26 or newer and omit the workspace-specific `PATH` line. Verify that Node reports an OpenSSL build supporting the selected algorithms before relying on the matrix.

Current deterministic result: **45 tests passed, 0 failed, 0 skipped**, plus **15 of 15 pure PQC profiles** passing native verification, independent verification, chain validation, and tamper rejection. Rerun the commands above to verify the current copy rather than relying on this statement alone.

## Qualification reports

`npm run qualify` writes owner-only files under `qualification/output/`:

- `x509.json` — tests and the complete ML-DSA/SLH-DSA matrix.
- `acme.json` — loopback ACME protocol results.
- `ocsp.json` — direct, delegated, negative, and HTTP results.
- `public-trust.json` — local lint results and optional live endpoint results.
- `cert-manager.json` — local YAML validation, clearly separated from cluster qualification.
- `summary.json` — aggregate local results and unresolved live gates.

A local `PASS` is not a production approval. The summary deliberately retains `UNQUALIFIED` gates for public ACME issuance, public OCSP, public TLS when not exercised, CT cryptographic/log inclusion verification, Kubernetes issuance/renewal, HSM custody, relying parties, and HA/backup/rollback.

## ACME client

The client implements flattened JWS, account `jwk`/`kid` handling, nonce consumption and bounded bad-nonce retry, POST-as-GET polling, bounded `Retry-After`, CSR finalization, and PEM chain retrieval. HTTPS and same-origin directory resources are mandatory. Loopback HTTP is available only for tests; there is no TLS verification-disable option.

Challenge solvers are explicit hooks. A solver must publish the challenge and return a cleanup function:

```js
import { AcmeClient, OpenSslProvider } from './dist/index.js'

const provider = new OpenSslProvider()
const accountKey = provider.generate('ecdsa-p256-sha256')
const certificateKey = provider.generate('ecdsa-p256-sha256')
const client = new AcmeClient({
  directoryUrl: 'https://acme-staging-v02.api.letsencrypt.org/directory',
  accountKey,
})
await client.createAccount(['mailto:pki-operations@example.com'])

const result = await client.issue(
  { commonName: 'app.example.com', dnsNames: ['app.example.com'] },
  certificateKey,
  {
    'dns-01': {
      async provision(challenge) {
        // Publish challenge.dns01Value at _acme-challenge.app.example.com
        // through your authenticated DNS provider, then wait for propagation.
        return async () => { /* Remove only the record created above. */ }
      },
    },
  },
)
```

The example hook is intentionally incomplete: credentials, DNS propagation, domain ownership, rate-limit policy, and persistent account-key storage are environment-specific. PQC CSRs require `allowExperimentalPqc: true`; this does not imply ACME CA support.

## OCSP

The OCSP implementation enforces CertID matching, response signatures, responder identity, delegated `ocspSigning` authorization, `ocspNoCheck`, nonces, freshness, and bounded HTTP bodies. Unknown serials/issuers return `unknown`, not `good`.

`RevocationStore` is an in-memory test/reference store. A production responder needs an authoritative persistent issuance/revocation database, HA, monitoring, secure responder-key custody, and disaster recovery. PQC OCSP responses require `allowPqc: true` and are private-trust-only.

## cert-manager profiles

- `profiles/cert-manager/classical-acme.yaml` — classical public ACME ClusterIssuer and Certificate with a DNS-01 Secret reference, without embedded credentials.
- `profiles/cert-manager/mldsa-private-ca.yaml` — SelfSigned ML-DSA-65 root, CA issuer, and ML-DSA-65 service certificate. Private experimental trust only.

Validate locally:

```bash
node dist/cli.js validate-cert-manager --file profiles/cert-manager/classical-acme.yaml
node dist/cli.js validate-cert-manager --file profiles/cert-manager/mldsa-private-ca.yaml
```

ML-DSA requires cert-manager **v1.22 or newer** and `MLDSAPrivateKeys=true` on **both controller and webhook**. Only the SelfSigned/CA flow is profiled. This package does not invent ACME ML-DSA or cert-manager SLH-DSA support. Local YAML validation is not admission, issuance, Secret parsing, renewal, or consumer interoperability.

## Explicit live public-TLS probe

No live network target is contacted by the default qualification. To opt in:

```bash
node dist/cli.js public-trust \
  --target https://example.com \
  --out qualification/output/public-trust-live.json
```

Or include one endpoint in the full run:

```bash
node dist/cli.js qualify --out qualification/output --live-target https://example.com
```

The probe uses `rejectUnauthorized: true`, normal hostname verification, system trust roots, bounded time and chain sizes, and TLS 1.2 or newer. It cannot disable certificate verification. External RSA SHA-384/SHA-512, ECDSA SHA-384/SHA-512, and P-384/P-521 chains are supported for verification. Legacy RSA-SHA1 certificates can also be parsed for live-chain diagnosis: SHA-1 on a leaf/intermediate is an error, while a self-signed legacy root produces a warning. These external profiles do not enable new local issuance. CT evidence can be detected, but SCT signature/log inclusion verification is not implemented and remains unqualified.

## Continuous integration

The repository-level `.github/workflows/qualification.yml` includes a `pki-automation` job. On every push, pull request, manual run, or reusable-workflow call, it:

1. Installs Node.js 26.15.1 and the exact locked dependencies.
2. Runs all tests, the complete PQC qualification matrix, and the production dependency audit.
3. Creates the npm tarball and a `.tgz.sha256` file.
4. Uploads the tarball, checksum, and six qualification reports as the `m2pqc-pki-automation-<commit>` artifact.

A green job confirms the deterministic local gates on the CI runner. It does not close the live public-CA, Kubernetes, CT, HSM, OCSP-production, relying-party, or HA/rollback gates.

The manual `release.yml` workflow downloads that exact qualified tarball, checksum, and evidence. `scripts/prepare-release.mjs` verifies the standalone PKI checksum, requires 15/15 PQC profiles and zero failed tests, and adds the files to `evidence/pki-automation/`, `release-manifest.json`, and the release-wide `SHA256SUMS`. It does not silently rebuild a different PKI tarball during release packaging.

## Package

```bash
npm pack
```

The tarball includes source, compiled modules, profiles, tests, documentation, and the current qualification evidence. It excludes private keys because this package never writes generated private keys to its reports.
