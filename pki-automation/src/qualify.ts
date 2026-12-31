import { spawn } from 'node:child_process'
import { chmod, mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ALGORITHMS, type SignatureAlgorithm } from './algorithms.js'
import { OpenSslProvider } from './provider.js'
import { issueCertificate, parseCertificate, verifyCertificateSignature, verifyChain } from './x509.js'
import { verifyWithNoble } from './noble-verifier.js'
import { validateCertManagerYaml } from './cert-manager.js'
import { qualifyPublicEndpoint, type LivePublicTrustResult } from './live-public-trust.js'

const packageRoot = fileURLToPath(new URL('..', import.meta.url))

export interface LocalTestReport {
  result: 'PASS' | 'FAIL'
  tests: number
  passed: number
  failed: number
  skipped: number
  durationMs: number
  names: string[]
  failureOutput?: string
}

export async function runLocalTestFile(filename: string): Promise<LocalTestReport> {
  const output = await new Promise<{ stdout: string; stderr: string; code: number }>((done, reject) => {
    const child = spawn(process.execPath, ['--test', '--test-reporter=tap', join(packageRoot, 'tests', filename)], {
      cwd: packageRoot, timeout: 180_000, killSignal: 'SIGTERM', env: { ...process.env, NODE_OPTIONS: undefined },
    })
    let stdout = ''
    let stderr = ''
    child.stdout.setEncoding('utf8').on('data', (chunk) => { stdout += chunk })
    child.stderr.setEncoding('utf8').on('data', (chunk) => { stderr += chunk })
    child.once('error', reject)
    child.once('close', (code) => done({ stdout, stderr, code: code ?? 1 }))
  })
  const number = (label: string): number => Number(new RegExp(`^# ${label} ([0-9.]+)$`, 'm').exec(output.stdout)?.[1] ?? 0)
  const passed = number('pass')
  const failed = number('fail')
  const skipped = number('skipped') + number('todo')
  const names = [...output.stdout.matchAll(/^(?:not )?ok \d+ - ([^\n]+)$/gm)].map((match) => match[1])
  const result = output.code === 0 && failed === 0 && passed > 0 ? 'PASS' : 'FAIL'
  return {
    result, tests: number('tests') || passed + failed + skipped, passed, failed, skipped,
    durationMs: number('duration_ms'), names,
    ...(result === 'FAIL' ? { failureOutput: `${output.stdout}\n${output.stderr}`.slice(-12_000) } : {}),
  }
}

export interface PqcMatrixEntry {
  algorithm: SignatureAlgorithm
  oid: string
  standard: string
  result: 'PASS' | 'FAIL'
  nativeSignatureVerification: boolean
  independentNobleVerification: boolean
  chainValidation: boolean
  tamperRejected: boolean
  publicKeyBytes: number
  signatureBytes: number
  durationMs: number
  error?: string
}

export async function qualifyPqcMatrix(): Promise<PqcMatrixEntry[]> {
  const provider = new OpenSslProvider()
  const results: PqcMatrixEntry[] = []
  for (const profile of ALGORITHMS.filter((item) => item.pqc)) {
    const started = performance.now()
    const entry: PqcMatrixEntry = {
      algorithm: profile.id, oid: profile.oid, standard: profile.standard, result: 'FAIL',
      nativeSignatureVerification: false, independentNobleVerification: false,
      chainValidation: false, tamperRejected: false, publicKeyBytes: profile.publicKeyBytes!, signatureBytes: profile.signatureBytes!, durationMs: 0,
    }
    try {
      const rootKey = provider.generate(profile.id)
      const leafKey = provider.generate(profile.id)
      const validity = { notBefore: new Date('2026-12-29T00:00:00Z'), notAfter: new Date('2027-12-29T00:00:00Z') }
      const root = issueCertificate({
        subject: { commonName: `M2PQC qualification ${profile.id} root` }, publicKey: rootKey.publicKey,
        issuerKey: rootKey, ...validity, isCa: true, pathLength: 0,
      }, provider)
      const leaf = issueCertificate({
        subject: { commonName: 'matrix.example.test', dnsNames: ['matrix.example.test'] },
        publicKey: leafKey.publicKey, issuerKey: rootKey, issuerCertificate: root, ...validity,
      }, provider)
      entry.nativeSignatureVerification = verifyCertificateSignature(root, root, provider) && verifyCertificateSignature(leaf, root, provider)
      entry.independentNobleVerification = verifyWithNoble(root, root) && verifyWithNoble(leaf, root)
      entry.chainValidation = verifyChain([leaf, root], [root], {
        now: new Date('2026-12-30T12:00:00Z'), requireAki: true, independentVerifier: verifyWithNoble,
      }).valid
      const altered = Buffer.from(leaf.der)
      altered[altered.length - 1] ^= 1
      entry.tamperRejected = !verifyCertificateSignature(parseCertificate(altered), root, provider) && !verifyWithNoble(parseCertificate(altered), root)
      if (Object.values({ native: entry.nativeSignatureVerification, independent: entry.independentNobleVerification, chain: entry.chainValidation, tamper: entry.tamperRejected }).every(Boolean)) entry.result = 'PASS'
    } catch (error) {
      entry.error = error instanceof Error ? error.message : String(error)
    }
    entry.durationMs = Math.round((performance.now() - started) * 100) / 100
    results.push(entry)
  }
  return results
}

async function writeJson(path: string, value: unknown): Promise<void> {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 })
  const temporary = `${path}.${process.pid}.tmp`
  await writeFile(temporary, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 })
  await rename(temporary, path)
  await chmod(path, 0o600)
}

function environment() {
  return {
    node: process.version,
    openssl: process.versions.openssl,
    platform: process.platform,
    architecture: process.arch,
    provider: 'Node.js crypto / OpenSSL',
    independentVerifier: '@noble/post-quantum 0.8.1 (development-only)',
  }
}

export async function runQualification(outDirectory: string, liveTarget?: string): Promise<{ localResult: 'PASS' | 'FAIL'; summaryPath: string }> {
  const out = resolve(outDirectory)
  await mkdir(out, { recursive: true, mode: 0o700 })
  await chmod(out, 0o700)
  const generatedAt = new Date().toISOString()

  const x509Tests = await runLocalTestFile('x509.test.mjs')
  const matrix = await qualifyPqcMatrix()
  const x509 = {
    generatedAt, scope: 'local-deterministic', environment: environment(), tests: x509Tests,
    pqcMatrix: matrix,
    result: x509Tests.result === 'PASS' && matrix.every((entry) => entry.result === 'PASS') ? 'PASS' : 'FAIL',
    limitations: ['No CMVP validation claim', 'No HSM custody claim', 'No relying-party interoperability claim'],
  }
  await writeJson(join(out, 'x509.json'), x509)

  const acmeTests = await runLocalTestFile('acme.test.mjs')
  const acme = {
    generatedAt, scope: 'loopback-protocol-tests-only', tests: acmeTests, result: acmeTests.result,
    livePublicCaIssuance: 'UNQUALIFIED', productionAccountAndRateLimits: 'UNQUALIFIED',
    notes: ['HTTP-01 and DNS-01 hooks are implemented; real DNS and webserver integrations are environment-specific.', 'PQC ACME CSR support is experimental opt-in, not a public-CA support claim.'],
  }
  await writeJson(join(out, 'acme.json'), acme)

  const ocspTests = await runLocalTestFile('ocsp.test.mjs')
  const ocsp = {
    generatedAt, scope: 'local-deterministic-and-loopback-http', tests: ocspTests, result: ocspTests.result,
    livePublicOcsp: 'UNQUALIFIED', highAvailabilityAndPersistence: 'UNQUALIFIED',
    notes: ['PQC OCSP responses are private-trust-only and require allowPqc.', 'The in-memory revocation store is a test component, not a production revocation database.'],
  }
  await writeJson(join(out, 'ocsp.json'), ocsp)

  const publicTrustTests = await runLocalTestFile('public-trust.test.mjs')
  let live: LivePublicTrustResult | { status: 'UNQUALIFIED' | 'FAIL'; error?: string } = { status: 'UNQUALIFIED' }
  if (liveTarget) {
    try { live = await qualifyPublicEndpoint(liveTarget) }
    catch (error) { live = { status: 'FAIL', error: error instanceof Error ? error.message : String(error) } }
  }
  const publicTrust = {
    generatedAt, scope: 'local-lint-plus-explicit-live-tls', tests: publicTrustTests,
    localResult: publicTrustTests.result, live,
    ctCryptographicVerificationAndLogInclusion: 'UNQUALIFIED',
    relyingPartyInterop: 'UNQUALIFIED',
  }
  await writeJson(join(out, 'public-trust.json'), publicTrust)

  const certManagerTests = await runLocalTestFile('cert-manager.test.mjs')
  const profiles = []
  for (const name of ['classical-acme.yaml', 'mldsa-private-ca.yaml']) {
    const path = join(packageRoot, 'profiles', 'cert-manager', name)
    profiles.push({ name, validation: validateCertManagerYaml(await readFile(path, 'utf8')) })
  }
  const certManager = {
    generatedAt, tests: certManagerTests, profiles,
    localResult: certManagerTests.result === 'PASS' && profiles.every((profile) => profile.validation.result === 'PASS') ? 'PASS' : 'FAIL',
    kubernetesAdmissionAndIssuance: 'UNQUALIFIED', consumerInteropAndRollback: 'UNQUALIFIED',
  }
  await writeJson(join(out, 'cert-manager.json'), certManager)

  const localResults = [x509.result, acme.result, ocsp.result, publicTrustTests.result, certManager.localResult]
  const localResult = localResults.every((result) => result === 'PASS') ? 'PASS' : 'FAIL'
  const testReports = [x509Tests, acmeTests, ocspTests, publicTrustTests, certManagerTests]
  const summary = {
    generatedAt,
    product: '@m2pqc/pki-automation',
    localResult,
    qualificationStatus: localResult === 'PASS' ? 'LOCAL_CHECKS_PASS_LIVE_GATES_OPEN' : 'LOCAL_CHECKS_FAILED',
    productionApproved: false,
    totals: {
      tests: testReports.reduce((sum, report) => sum + report.tests, 0),
      passed: testReports.reduce((sum, report) => sum + report.passed, 0),
      failed: testReports.reduce((sum, report) => sum + report.failed, 0),
      skipped: testReports.reduce((sum, report) => sum + report.skipped, 0),
      pqcProfilesPassed: matrix.filter((entry) => entry.result === 'PASS').length,
      pqcProfilesTotal: matrix.length,
    },
    liveGates: {
      publicAcmeIssuance: 'UNQUALIFIED',
      publicOcsp: 'UNQUALIFIED',
      publicTls: liveTarget ? ('nativePathValidated' in live ? live.lint.result : 'FAIL') : 'UNQUALIFIED',
      ctCryptographicVerificationAndLogInclusion: 'UNQUALIFIED',
      kubernetesAdmissionIssuanceRenewal: 'UNQUALIFIED',
      hsmKeyCustody: 'UNQUALIFIED',
      relyingPartyInteroperability: 'UNQUALIFIED',
      highAvailabilityBackupRestoreRollback: 'UNQUALIFIED',
    },
    reports: ['x509.json', 'acme.json', 'ocsp.json', 'public-trust.json', 'cert-manager.json'],
    environment: environment(),
  }
  const summaryPath = join(out, 'summary.json')
  await writeJson(summaryPath, summary)
  return { localResult, summaryPath }
}
