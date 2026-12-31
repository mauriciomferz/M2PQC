import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const toolkitPackage = JSON.parse(fs.readFileSync(path.join(root, 'toolkit/package.json'), 'utf8'))
const appPackage = JSON.parse(fs.readFileSync(path.join(root, 'app/package.json'), 'utf8'))
const pkiPackage = JSON.parse(fs.readFileSync(path.join(root, 'pki-automation/package.json'), 'utf8'))
const pkiArtifactDir = process.env.PKI_AUTOMATION_ARTIFACT_DIR
  ? path.resolve(root, process.env.PKI_AUTOMATION_ARTIFACT_DIR)
  : path.join(root, 'pki-automation')
const version = toolkitPackage.version
const evidenceNames = ['nist-kat.json', 'interoperability.json', 'qualification-summary.json']
const pkiEvidenceNames = ['x509.json', 'acme.json', 'ocsp.json', 'public-trust.json', 'cert-manager.json', 'summary.json']
const forbiddenKeys = new Set([
  'privateKey', 'secretKey', 'sharedSecret', 'seed', 'sk', 'dk', 'd', 'z',
  'skSeed', 'skPrf', 'pkSeed', 'k', 'additionalRandomness',
])

assert.equal(process.version, 'v26.15.1', 'Release packaging requires the qualified Node.js 26.15.1 LTS runtime.')
assert.equal(appPackage.version, version, 'Toolkit and app versions must match before packaging.')
assert.ok(fs.statSync(path.join(root, 'toolkit/dist/cli.js')).isFile(), 'Build the toolkit before packaging.')
assert.ok(fs.statSync(path.join(root, 'app/dist/index.html')).isFile(), 'Build the app before packaging.')

function assertNoPrivateValues(value) {
  if (Array.isArray(value)) {
    value.forEach(assertNoPrivateValues)
    return
  }
  if (!value || typeof value !== 'object') return
  for (const [key, child] of Object.entries(value)) {
    assert.ok(!forbiddenKeys.has(key), `Evidence contains forbidden field: ${key}`)
    assertNoPrivateValues(child)
  }
}

const evidence = {}
for (const name of evidenceNames) {
  const source = JSON.parse(fs.readFileSync(path.join(root, 'toolkit/qualification/output', name), 'utf8'))
  const publicCopy = JSON.parse(fs.readFileSync(path.join(root, 'app/public/qualification', name), 'utf8'))
  const builtCopy = JSON.parse(fs.readFileSync(path.join(root, 'app/dist/qualification', name), 'utf8'))
  assertNoPrivateValues(source)
  assert.deepEqual(publicCopy, source, `App public ${name} is stale.`)
  assert.deepEqual(builtCopy, source, `Built app ${name} is stale.`)
  evidence[name] = source
}

const summary = evidence['qualification-summary.json']
assert.equal(summary.result, 'PASS')
assert.equal(summary.knownAnswer.total, 153)
assert.equal(summary.interoperability.profiles, 8)
assert.equal(summary.interoperability.twoWayOperations, 16)
assert.equal(summary.productionApproval, false)
assert.equal(summary.cmvpValidationClaim, 'none')
assert.equal(summary.hsmKeyCustodyClaim, 'none')

const pkiArchive = `m2pqc-pki-automation-${pkiPackage.version}.tgz`
const pkiChecksum = `${pkiArchive}.sha256`
const pkiArchivePath = path.join(pkiArtifactDir, pkiArchive)
const pkiChecksumPath = path.join(pkiArtifactDir, pkiChecksum)
assert.ok(fs.statSync(pkiArchivePath).isFile(), 'Qualified PKI automation archive is missing.')
assert.ok(fs.statSync(pkiChecksumPath).isFile(), 'Qualified PKI automation checksum is missing.')
const escapedArchive = pkiArchive.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const checksumMatch = new RegExp(`^([0-9a-f]{64})\\s+\\*?${escapedArchive}$`, 'm')
  .exec(fs.readFileSync(pkiChecksumPath, 'utf8').trim())
assert.ok(checksumMatch, 'PKI automation checksum file does not name the expected archive.')
const actualPkiDigest = createHash('sha256').update(fs.readFileSync(pkiArchivePath)).digest('hex')
assert.equal(actualPkiDigest, checksumMatch[1], 'PKI automation archive checksum verification failed.')

const pkiEvidence = {}
for (const name of pkiEvidenceNames) {
  const source = JSON.parse(fs.readFileSync(path.join(pkiArtifactDir, 'qualification/output', name), 'utf8'))
  assertNoPrivateValues(source)
  pkiEvidence[name] = source
}
const pkiSummary = pkiEvidence['summary.json']
assert.equal(pkiSummary.localResult, 'PASS')
assert.equal(pkiSummary.productionApproved, false)
assert.equal(pkiSummary.totals.failed, 0)
assert.equal(pkiSummary.totals.pqcProfilesTotal, 15)
assert.equal(pkiSummary.totals.pqcProfilesPassed, 15)

const releaseDir = path.join(root, 'release', `m2pqc-${version}`)
const evidenceDir = path.join(releaseDir, 'evidence')
const pkiEvidenceDir = path.join(evidenceDir, 'pki-automation')
fs.mkdirSync(pkiEvidenceDir, { recursive: true })

const packOutput = execFileSync('npm', [
  'pack', './toolkit', '--pack-destination', releaseDir, '--json',
], { cwd: root, encoding: 'utf8' })
const packResult = JSON.parse(packOutput)
const toolkitArchive = packResult[0]?.filename
assert.ok(toolkitArchive?.endsWith('.tgz'), 'npm did not produce a toolkit archive.')
const packagedPaths = new Set((packResult[0]?.files ?? []).map((file) => file.path))
for (const requiredPath of [
  'dist/cli.js',
  'scripts/setup.mjs',
  'engine/cryptoscan/pkg/analyzer/context.go',
  'engine/cryptoscan/pkg/analyzer/context_unicode_test.go',
  'schemas/bom-1.6.schema.json',
  'schemas/jsf-0.82.schema.json',
  'schemas/spdx.schema.json',
]) {
  assert.ok(packagedPaths.has(requiredPath), `Toolkit archive is missing ${requiredPath}.`)
}

const appArchive = `m2pqc-app-${version}.tar.gz`
const archive = spawnSync('tar', ['-czf', path.join(releaseDir, appArchive), '-C', path.join(root, 'app/dist'), '.'], {
  cwd: root,
  stdio: 'inherit',
})
if (archive.error) throw archive.error
assert.equal(archive.status, 0, 'Application archive creation failed.')

for (const name of evidenceNames) {
  fs.copyFileSync(
    path.join(root, 'toolkit/qualification/output', name),
    path.join(evidenceDir, name),
  )
}

fs.copyFileSync(pkiArchivePath, path.join(releaseDir, pkiArchive))
fs.copyFileSync(pkiChecksumPath, path.join(releaseDir, pkiChecksum))
for (const name of pkiEvidenceNames) {
  fs.copyFileSync(
    path.join(pkiArtifactDir, 'qualification/output', name),
    path.join(pkiEvidenceDir, name),
  )
}

const manifest = {
  schemaVersion: '1.1',
  product: 'M2PQC',
  version,
  generatedAt: new Date().toISOString(),
  sourceRevision: process.env.GITHUB_SHA ?? 'local',
  runtime: {
    node: process.versions.node,
    openssl: process.versions.openssl,
  },
  qualification: summary,
  pkiAutomationQualification: pkiSummary,
  artifacts: [
    { file: toolkitArchive, kind: 'installable Node.js toolkit package' },
    { file: appArchive, kind: 'static production web application' },
    { file: pkiArchive, kind: 'installable PKI automation package' },
    { file: pkiChecksum, kind: 'PKI automation package SHA-256 checksum' },
    ...evidenceNames.map((name) => ({ file: `evidence/${name}`, kind: 'qualification evidence' })),
    ...pkiEvidenceNames.map((name) => ({ file: `evidence/pki-automation/${name}`, kind: 'PKI automation qualification evidence' })),
  ],
  productionApproval: false,
  cmvpValidationClaim: 'none',
  hsmKeyCustodyClaim: 'none',
  publicationStatus: 'packaged-not-published',
}
fs.writeFileSync(path.join(releaseDir, 'release-manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`)

function filesUnder(directory, prefix = '') {
  return fs.readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const relative = prefix ? `${prefix}/${entry.name}` : entry.name
    if (entry.isDirectory()) return filesUnder(path.join(directory, entry.name), relative)
    return entry.isFile() && entry.name !== 'SHA256SUMS' ? [relative] : []
  }).sort()
}

const checksums = filesUnder(releaseDir).map((name) => {
  const digest = createHash('sha256').update(fs.readFileSync(path.join(releaseDir, name))).digest('hex')
  return `${digest}  ${name}`
})
fs.writeFileSync(path.join(releaseDir, 'SHA256SUMS'), `${checksums.join('\n')}\n`)

for (const line of checksums) {
  const [expected, name] = line.split('  ')
  const actual = createHash('sha256').update(fs.readFileSync(path.join(releaseDir, name))).digest('hex')
  assert.equal(actual, expected, `Checksum verification failed for ${name}.`)
}

console.log(`Qualified release ${version} packaged at ${path.relative(root, releaseDir)}`)
console.log(`Toolkit: ${toolkitArchive}`)
console.log(`App: ${appArchive}`)
console.log(`PKI automation: ${pkiArchive}`)
console.log(`Checksums: ${checksums.length} files verified; package not published.`)
