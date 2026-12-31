import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import { after, before, test } from 'node:test'
import {
  PQC_PROFILES,
  encodeExpandedKemPrivateKey,
  encodePqcPrivateKey,
  encodePqcPublicKey,
  runCrossImplementationTests,
  runNistKnownAnswerTests,
  writeQualificationArtifacts,
} from '../dist/index.js'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const cli = path.join(root, 'dist', 'cli.js')
const vectorPath = path.join(root, 'qualification', 'vectors', 'nist-acvp.json')
const output = path.join(root, '.qualification-test-output')
let knownAnswer
let interoperability

function runCli(args) {
  return spawnSync(process.execPath, [cli, ...args], {
    cwd: root,
    encoding: 'utf8',
    timeout: 120_000,
  })
}

function assertNoSecretValues(report) {
  const serialized = JSON.stringify(report)
  for (const forbidden of ['"privateKey":', '"secretKey":', '"sharedSecret":', '"seed":', 'BEGIN PRIVATE KEY']) {
    assert.equal(serialized.includes(forbidden), false, `Unexpected secret field: ${forbidden}`)
  }
}

function writeModifiedBundle(name, modify) {
  const bundle = JSON.parse(fs.readFileSync(vectorPath, 'utf8'))
  modify(bundle)
  const file = path.join(output, name)
  fs.writeFileSync(file, `${JSON.stringify(bundle)}\n`, { mode: 0o600 })
  return file
}

before(async () => {
  fs.rmSync(output, { recursive: true, force: true })
  fs.mkdirSync(output, { recursive: true })
  knownAnswer = runNistKnownAnswerTests()
  interoperability = await runCrossImplementationTests()
})

after(() => {
  fs.rmSync(output, { recursive: true, force: true })
})

test('official known-answer suite covers every profile and expected accept/reject cases', () => {
  assert.equal(knownAnswer.result, 'PASS')
  assert.deepEqual(knownAnswer.summary, {
    total: 153,
    keyGeneration: 18,
    kemDecapsulation: 105,
    signatureVerification: 30,
    acceptedSignatures: 15,
    rejectedSignatures: 15,
  })
  assert.equal(knownAnswer.source.commit, '15c0f3deeefbfa8cb6cd32a99e1ca3b738c66bf0')
  assert.match(knownAnswer.source.bundleSha256, /^[a-f0-9]{64}$/)
  const keyGenProfiles = new Set(knownAnswer.tests.filter((item) => item.operation === 'keyGen').map((item) => item.profile))
  assert.deepEqual([...keyGenProfiles].sort(), PQC_PROFILES.map((profile) => profile.id).sort())
  assert.equal(knownAnswer.tests.filter((item) => item.operation === 'decapsulation').length, 105)
  assert.equal(knownAnswer.tests.filter((item) => item.rejectedAt === 'verification').length, 15)
  const samples = Object.fromEntries(knownAnswer.source.projections.map((item) => [item.projection, item.isSample]))
  assert.deepEqual(samples, {
    mlKemKeyGen: false,
    mlKemEncapDecap: true,
    mlDsaKeyGen: false,
    mlDsaSigVer: false,
    slhDsaKeyGen: true,
    slhDsaSigVer: true,
  })
  assertNoSecretValues(knownAnswer)
})

test('vector bundle tampering fails integrity verification before execution', () => {
  const file = writeModifiedBundle('tampered-integrity.json', (bundle) => {
    bundle.files.mlKemKeyGen.testGroups[0].tests[0].tcId = 999999
  })
  assert.throws(() => runNistKnownAnswerTests(file), /VECTOR_INTEGRITY_FAILED/)
})

test('a consistently rehashed but semantically altered expected result still fails', () => {
  const file = writeModifiedBundle('tampered-semantic.json', (bundle) => {
    const testCase = bundle.files.mlDsaSigVer.testGroups[0].tests[0]
    testCase.testPassed = !testCase.testPassed
    bundle.bundleSha256 = createHash('sha256').update(JSON.stringify(bundle.files)).digest('hex')
  })
  assert.throws(() => runNistKnownAnswerTests(file), /KAT_FAILED/)
})

test('standard DER adapters enforce explicit profiles and primitive kinds', () => {
  const publicKey = Buffer.alloc(32)
  const privateKey = Buffer.alloc(64)
  for (const profile of PQC_PROFILES) {
    assert.ok(encodePqcPublicKey(profile.id, publicKey).length > publicKey.length)
    assert.ok(encodePqcPrivateKey(profile.id, privateKey).length > privateKey.length)
  }
  assert.throws(() => encodePqcPublicKey('rsa-2048', publicKey), /PROFILE_NOT_ALLOWED/)
  assert.throws(() => encodeExpandedKemPrivateKey('ml-dsa-65', privateKey), /PROFILE_KIND_MISMATCH/)
})

test('two-way interoperability uses an independent development-only oracle', () => {
  assert.equal(interoperability.result, 'PASS')
  assert.deepEqual(interoperability.summary, {
    profiles: 8,
    mlKemProfiles: 3,
    mlDsaProfiles: 3,
    slhDsaProfiles: 2,
    twoWayOperations: 16,
  })
  assert.equal(interoperability.providers.oracle.name, '@noble/post-quantum')
  assert.equal(interoperability.providers.oracle.version, '0.8.1')
  assert.equal(interoperability.providers.oracle.dependencyScope, 'development-only')
  assert.equal(interoperability.providers.oracle.independentImplementation, true)
  assert.equal(interoperability.providers.oracle.independentlyAudited, false)
  assert.equal(interoperability.providers.oracle.productionProvider, false)
  assert.ok(interoperability.tests.every((item) => item.publicKeysMatch && item.directions.length === 2))
  assert.ok(interoperability.tests.filter((item) => item.kind !== 'kem').every((item) =>
    item.family === 'ML-KEM' || item.wrongContextRejectedByBoth))
  assertNoSecretValues(interoperability)
})

test('explicit interoperability selection and unknown profiles fail closed', async () => {
  const selected = await runCrossImplementationTests(['ml-kem-512', 'ml-dsa-44'])
  assert.equal(selected.summary.profiles, 2)
  assert.deepEqual(selected.tests.map((item) => item.profile), ['ml-kem-512', 'ml-dsa-44'])
  await assert.rejects(() => runCrossImplementationTests(['rsa-2048']), /PROFILE_NOT_ALLOWED/)
})

test('qualification artifacts enforce 0600 and contain no private values', () => {
  const directory = path.join(output, 'artifacts')
  fs.mkdirSync(directory, { recursive: true })
  for (const name of ['nist-kat.json', 'interoperability.json', 'qualification-summary.json']) {
    fs.writeFileSync(path.join(directory, name), 'old artifact\n', { mode: 0o644 })
    fs.chmodSync(path.join(directory, name), 0o644)
  }
  const artifacts = writeQualificationArtifacts(directory, { knownAnswer, interoperability })
  assert.deepEqual(artifacts.map((file) => path.basename(file)), [
    'nist-kat.json', 'interoperability.json', 'qualification-summary.json',
  ])
  for (const artifact of artifacts) {
    assert.equal(fs.statSync(artifact).mode & 0o777, 0o600)
    assertNoSecretValues(JSON.parse(fs.readFileSync(artifact, 'utf8')))
  }
  const summary = JSON.parse(fs.readFileSync(path.join(directory, 'qualification-summary.json'), 'utf8'))
  assert.equal(summary.productionApproval, false)
  assert.equal(summary.cmvpValidationClaim, 'none')
  assert.equal(summary.hsmKeyCustodyClaim, 'none')
})

test('CLI runs both suites offline and emits all three evidence artifacts', () => {
  const directory = path.join(output, 'cli')
  const result = runCli(['qualify', 'all', '--out', directory])
  assert.equal(result.status, 0, result.stderr)
  assert.match(result.stdout, /PASS: 153 known-answer cases; 8 interoperability profiles/)
  assert.match(result.stdout, /Two-way primitive operations: 16/)
  assert.match(result.stdout, /production approval, HSM custody, and CMVP validation claims remain none/)
  for (const name of ['nist-kat.json', 'interoperability.json', 'qualification-summary.json']) {
    const artifact = path.join(directory, name)
    assert.equal(fs.statSync(artifact).mode & 0o777, 0o600)
    assertNoSecretValues(JSON.parse(fs.readFileSync(artifact, 'utf8')))
  }
})

test('Noble remains a development dependency and never a production runtime dependency', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'))
  assert.equal(manifest.dependencies['@noble/post-quantum'], undefined)
  assert.equal(manifest.devDependencies['@noble/post-quantum'], '0.8.1')
})
