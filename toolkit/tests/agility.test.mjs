import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import { after, before, test } from 'node:test'
import {
  DEFAULT_BACKUP_SIGNATURE_PROFILE,
  DEFAULT_KEM_PROFILE,
  DEFAULT_SIGNATURE_PROFILE,
  PQC_PROFILES,
  OpenSslPqcProvider,
  createKemOperations,
  createMigrationPlan,
  createSignatureOperations,
  getPqcProfile,
  runPqcSelfTest,
  scanProject,
  writeAgilityArtifacts,
} from '../dist/index.js'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const cli = path.join(root, 'dist', 'cli.js')
const output = path.join(root, '.agility-test-output')
const demoOutput = path.join(output, 'demo-output')
const target = path.join(root, 'synthetic-app')
let report
let provider
let plan
let selfTest

function runCli(args, environment = {}) {
  return spawnSync(process.execPath, [cli, ...args], {
    cwd: root,
    encoding: 'utf8',
    timeout: 120_000,
    env: { ...process.env, ...environment },
  })
}

function assertPrivateMaterialAbsent(value) {
  const serialized = JSON.stringify(value)
  assert.equal(serialized.includes('"privateKey":'), false)
  assert.equal(serialized.includes('"publicKey":'), false)
  assert.equal(serialized.includes('"sharedSecret":'), false)
  assert.equal(serialized.includes('BEGIN PRIVATE KEY'), false)
  assert.equal(serialized.includes('BEGIN PUBLIC KEY'), false)
}

before(async () => {
  fs.rmSync(output, { recursive: true, force: true })
  fs.mkdirSync(output, { recursive: true })
  const demo = await scanProject({
    target,
    outDir: demoOutput,
    demo: true,
  })
  report = demo.report
  provider = new OpenSslPqcProvider()
  plan = createMigrationPlan(report)
  selfTest = runPqcSelfTest(undefined, provider)
})

after(() => {
  fs.rmSync(output, { recursive: true, force: true })
})

test('catalog exposes exactly 18 frozen standardized profiles with correct categories', () => {
  assert.equal(PQC_PROFILES.length, 18)
  assert.equal(new Set(PQC_PROFILES.map((profile) => profile.id)).size, 18)
  assert.equal(PQC_PROFILES.filter((profile) => profile.standard === 'FIPS 203').length, 3)
  assert.equal(PQC_PROFILES.filter((profile) => profile.standard === 'FIPS 204').length, 3)
  assert.equal(PQC_PROFILES.filter((profile) => profile.standard === 'FIPS 205').length, 12)
  assert.equal(PQC_PROFILES.filter((profile) => profile.family === 'SLH-DSA').length, 12)
  assert.ok(Object.isFrozen(PQC_PROFILES))
  assert.ok(PQC_PROFILES.every((profile) => Object.isFrozen(profile)))
  assert.ok(PQC_PROFILES.every((profile) => profile.standardUrl.startsWith('https://csrc.nist.gov/pubs/fips/')))

  const expectedCategories = {
    'ml-kem-512': 1,
    'ml-kem-768': 3,
    'ml-kem-1024': 5,
    'ml-dsa-44': 2,
    'ml-dsa-65': 3,
    'ml-dsa-87': 5,
  }
  for (const [id, category] of Object.entries(expectedCategories)) {
    assert.equal(getPqcProfile(id).securityCategory, category, id)
  }
  for (const profile of PQC_PROFILES.filter((profile) => profile.family === 'SLH-DSA')) {
    const bits = profile.id.match(/-(128|192|256)[sf]$/)?.[1]
    assert.equal(profile.securityCategory, { 128: 1, 192: 3, 256: 5 }[bits], profile.id)
    assert.equal(profile.kind, 'signature')
  }
  assert.equal(DEFAULT_KEM_PROFILE, 'ml-kem-768')
  assert.equal(DEFAULT_SIGNATURE_PROFILE, 'ml-dsa-65')
  assert.equal(DEFAULT_BACKUP_SIGNATURE_PROFILE, 'slh-dsa-sha2-128s')
  assert.equal(getPqcProfile(' ML_DSA_65 ').id, 'ml-dsa-65')
})

test('ML-KEM performs a real round trip and implicit rejection on altered ciphertext', () => {
  const operations = createKemOperations('ml-kem-768', provider)
  const keyPair = operations.generateKeyPair()
  const encapsulated = operations.encapsulate(keyPair.publicKey)
  const opened = operations.decapsulate(keyPair.privateKey, encapsulated.ciphertext)
  const alteredCiphertext = Buffer.from(encapsulated.ciphertext)
  alteredCiphertext[0] ^= 1
  const rejectedSecret = operations.decapsulate(keyPair.privateKey, alteredCiphertext)
  try {
    assert.equal(encapsulated.ciphertext.length, 1088)
    assert.equal(encapsulated.sharedSecret.length, 32)
    assert.equal(opened.length, 32)
    assert.ok(encapsulated.sharedSecret.equals(opened))
    assert.equal(rejectedSecret.length, 32)
    assert.equal(rejectedSecret.equals(encapsulated.sharedSecret), false)
  } finally {
    encapsulated.sharedSecret.fill(0)
    opened.fill(0)
    rejectedSecret.fill(0)
  }
})

test('ML-DSA verifies valid signatures and rejects message, signature, and context tampering', () => {
  const operations = createSignatureOperations('ml-dsa-65', provider)
  const keyPair = operations.generateKeyPair()
  const message = Buffer.from('release-manifest:v42', 'utf8')
  const context = Buffer.from('m2pqc-release-signature-v1', 'utf8')
  const signature = operations.sign(keyPair.privateKey, message, context)
  const alteredMessage = Buffer.from(message)
  alteredMessage[0] ^= 1
  const alteredSignature = Buffer.from(signature)
  alteredSignature[0] ^= 1

  assert.equal(signature.length, 3309)
  assert.equal(operations.verify(keyPair.publicKey, message, signature, context), true)
  assert.equal(operations.verify(keyPair.publicKey, alteredMessage, signature, context), false)
  assert.equal(operations.verify(keyPair.publicKey, message, alteredSignature, context), false)
  assert.equal(operations.verify(keyPair.publicKey, message, signature, Buffer.from('other-context')), false)
})

test('representative SLH-DSA SHA2/SHAKE, s/f, and category variants sign and verify', () => {
  const profiles = [
    'slh-dsa-sha2-128s',
    'slh-dsa-shake-128f',
    'slh-dsa-sha2-192f',
    'slh-dsa-shake-192s',
    'slh-dsa-sha2-256s',
    'slh-dsa-shake-256f',
  ]
  for (const id of profiles) {
    const operations = createSignatureOperations(id, provider)
    const keyPair = operations.generateKeyPair()
    const message = Buffer.from(`signed-message:${id}`, 'utf8')
    const signature = operations.sign(keyPair.privateKey, message)
    assert.ok(signature.length > 0, id)
    assert.equal(operations.verify(keyPair.publicKey, message, signature), true, id)
    assert.equal(operations.verify(keyPair.publicKey, Buffer.concat([message, Buffer.from('!')]), signature), false, id)
  }
})

test('unknown profiles, wrong primitive kinds, and cross-profile keys fail closed', () => {
  assert.throws(() => getPqcProfile('rsa-2048'), /PROFILE_NOT_ALLOWED/)
  assert.throws(() => getPqcProfile('ml-kem-768', 'signature'), /PROFILE_KIND_MISMATCH/)
  assert.throws(() => createKemOperations('ml-dsa-65', provider), /PROFILE_KIND_MISMATCH/)
  assert.throws(() => createSignatureOperations('ml-kem-768', provider), /PROFILE_KIND_MISMATCH/)

  const keyPair = provider.generateKeyPair('ml-dsa-65')
  assert.throws(
    () => provider.sign('ml-dsa-44', keyPair.privateKey, Buffer.from('message')),
    /KEY_PROFILE_MISMATCH/,
  )
  assert.throws(
    () => provider.verify('ml-dsa-87', keyPair.publicKey, Buffer.from('message'), Buffer.alloc(1)),
    /KEY_PROFILE_MISMATCH/,
  )
  const kemKeyPair = provider.generateKeyPair('ml-kem-768')
  assert.throws(() => provider.encapsulate('ml-kem-512', kemKeyPair.publicKey), /KEY_PROFILE_MISMATCH/)
  assert.throws(
    () => provider.decapsulate('ml-kem-1024', kemKeyPair.privateKey, Buffer.alloc(1088)),
    /KEY_PROFILE_MISMATCH/,
  )
})

test('migration planning maps only classified vulnerable uses and retains manual review', () => {
  assert.equal(plan.migrations.length, 4)
  assert.deepEqual(plan.summary, { replace: 3, review: 1, fips203: 2, fips204: 1 })
  assert.deepEqual(plan.selectedProfiles, {
    kem: 'ml-kem-768',
    signature: 'ml-dsa-65',
    backupSignature: 'slh-dsa-sha2-128s',
  })
  const kemItems = plan.migrations.filter((item) => item.targetStandard === 'FIPS 203')
  assert.equal(kemItems.length, 2)
  assert.ok(kemItems.every((item) => item.sourcePrimitive === 'pke'))
  assert.ok(kemItems.every((item) => item.requiredSteps.some((step) => step.includes('KDF') && step.includes('AEAD'))))
  const signature = plan.migrations.find((item) => item.targetStandard === 'FIPS 204')
  assert.equal(signature.sourcePrimitive, 'signature')
  assert.deepEqual(signature.alternativeProfiles, ['slh-dsa-sha2-128s'])
  const review = plan.migrations.find((item) => item.action === 'review')
  assert.equal(review.kind, undefined)
  assert.equal(review.targetProfile, null)
  assert.equal(review.interoperability, 'manual-classification-required')
  assert.deepEqual(plan.policy, {
    silentClassicalFallback: false,
    automaticSourceRewrite: false,
    automaticProductionCutover: false,
    privateKeyConversion: false,
  })
  assert.match(plan.planId, /^m2pqc-agility-[a-f0-9]{64}$/)
})

test('self-test reports pass evidence without misrepresenting KAT, interoperability, HSM, or CMVP', () => {
  assert.equal(selfTest.result, 'PASS')
  assert.equal(selfTest.tests.length, 3)
  assert.ok(selfTest.tests.every((item) => item.validRoundTrip && item.tamperRejected))
  assert.ok(selfTest.tests.filter((item) => item.kind === 'signature').every((item) => item.wrongContextRejected))
  assert.equal(selfTest.provider.cmvpValidationClaim, 'none')
  assert.equal(selfTest.provider.softwareDevelopmentOnly, true)
  assert.ok(selfTest.limitations.some((item) => item.includes('not NIST known-answer')))
  assert.ok(selfTest.limitations.some((item) => item.includes('not HSM-backed')))
  assertPrivateMaterialAbsent(selfTest)
})

test('artifact replacement enforces 0600 and excludes private keys and shared secrets', () => {
  const directory = path.join(output, 'artifacts')
  fs.mkdirSync(directory, { recursive: true })
  for (const name of ['agility-plan.json', 'agility-self-test.json']) {
    fs.writeFileSync(path.join(directory, name), 'old world-readable artifact\n', { mode: 0o644 })
    fs.chmodSync(path.join(directory, name), 0o644)
  }
  const artifacts = writeAgilityArtifacts(directory, plan, selfTest)
  assert.deepEqual(artifacts.map((file) => path.basename(file)), ['agility-plan.json', 'agility-self-test.json'])
  for (const artifact of artifacts) {
    assert.equal(fs.statSync(artifact).mode & 0o777, 0o600)
    assertPrivateMaterialAbsent(JSON.parse(fs.readFileSync(artifact, 'utf8')))
  }
  assert.deepEqual(fs.readdirSync(directory).sort(), ['agility-plan.json', 'agility-self-test.json'])
})

test('CLI lists all profiles as machine-readable JSON', () => {
  const result = runCli(['agility', 'profiles', '--json'])
  assert.equal(result.status, 0, result.stderr)
  const profiles = JSON.parse(result.stdout)
  assert.equal(profiles.length, 18)
  assert.equal(profiles.find((profile) => profile.id === 'ml-dsa-44').securityCategory, 2)
})

test('CLI self-test accepts explicit profiles and reports the real provider', () => {
  const result = runCli([
    'agility', 'self-test',
    '--profile', 'ml-kem-512', 'ml-dsa-44', 'slh-dsa-shake-256f',
  ])
  assert.equal(result.status, 0, result.stderr)
  assert.match(result.stdout, /PASS ml-kem-512/)
  assert.match(result.stdout, /PASS ml-dsa-44/)
  assert.match(result.stdout, /PASS slh-dsa-shake-256f/)
  assert.match(result.stdout, /CMVP validation claim: none/)
})

test('CLI creates plan artifacts, performs no cutover, and rejects unknown profiles', () => {
  const directory = path.join(output, 'cli-plan')
  const reportPath = path.relative(root, path.join(demoOutput, 'report.json'))
  const result = runCli(['agility', 'plan', reportPath, '--out', directory])
  assert.equal(result.status, 0, result.stderr)
  assert.match(result.stdout, /3 replacement\(s\), 1 manual review item\(s\)/)
  assert.match(result.stdout, /No source files were rewritten and no production cutover was performed/)
  for (const name of ['agility-plan.json', 'agility-self-test.json']) {
    const artifact = path.join(directory, name)
    assert.equal(fs.statSync(artifact).mode & 0o777, 0o600)
    assertPrivateMaterialAbsent(JSON.parse(fs.readFileSync(artifact, 'utf8')))
  }

  const rejected = runCli(['agility', 'self-test', '--profile', 'rsa-2048'])
  assert.equal(rejected.status, 1)
  assert.match(rejected.stderr, /PROFILE_NOT_ALLOWED/)
})

test('CLI accepts reports beyond 16 MiB and enforces the configurable byte limit', () => {
  const largeReport = path.join(output, 'large-report.json')
  const padded = { ...report, ignoredPadding: 'x'.repeat(17 * 1024 * 1024) }
  fs.writeFileSync(largeReport, JSON.stringify(padded), { mode: 0o600 })
  assert.ok(fs.statSync(largeReport).size > 16 * 1024 * 1024)

  const accepted = runCli(['agility', 'plan', largeReport, '--out', path.join(output, 'large-plan')])
  assert.equal(accepted.status, 0, accepted.stderr)
  assert.match(accepted.stdout, /3 replacement\(s\), 1 manual review item\(s\)/)

  const rejected = runCli(['agility', 'plan', largeReport, '--out', path.join(output, 'limited-plan')], {
    M2PQC_MAX_REPORT_BYTES: '1024',
  })
  assert.equal(rejected.status, 1)
  assert.match(rejected.stderr, /exceeds the configured 1\.0 KiB limit/)
  assert.match(rejected.stderr, /M2PQC_MAX_REPORT_BYTES/)
})
