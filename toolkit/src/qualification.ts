import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  type KeyObject,
} from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  OpenSslPqcProvider,
  getPqcProfile,
  type PqcProfileId,
} from './agility.js'

const NIST_RELEASE = 'v1.1.0.42'
const NIST_COMMIT = '15c0f3deeefbfa8cb6cd32a99e1ca3b738c66bf0'
const DEFAULT_VECTOR_FILE = fileURLToPath(new URL('../qualification/vectors/nist-acvp.json', import.meta.url))
const MAX_VECTOR_BYTES = 64 * 1024 * 1024

export const DEFAULT_INTEROP_PROFILES: readonly PqcProfileId[] = Object.freeze([
  'ml-kem-512', 'ml-kem-768', 'ml-kem-1024',
  'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87',
  'slh-dsa-sha2-128s', 'slh-dsa-shake-128f',
])

const PROFILE_OIDS: Record<PqcProfileId, string> = {
  'ml-kem-512': '2.16.840.1.101.3.4.4.1',
  'ml-kem-768': '2.16.840.1.101.3.4.4.2',
  'ml-kem-1024': '2.16.840.1.101.3.4.4.3',
  'ml-dsa-44': '2.16.840.1.101.3.4.3.17',
  'ml-dsa-65': '2.16.840.1.101.3.4.3.18',
  'ml-dsa-87': '2.16.840.1.101.3.4.3.19',
  'slh-dsa-sha2-128s': '2.16.840.1.101.3.4.3.20',
  'slh-dsa-sha2-128f': '2.16.840.1.101.3.4.3.21',
  'slh-dsa-sha2-192s': '2.16.840.1.101.3.4.3.22',
  'slh-dsa-sha2-192f': '2.16.840.1.101.3.4.3.23',
  'slh-dsa-sha2-256s': '2.16.840.1.101.3.4.3.24',
  'slh-dsa-sha2-256f': '2.16.840.1.101.3.4.3.25',
  'slh-dsa-shake-128s': '2.16.840.1.101.3.4.3.26',
  'slh-dsa-shake-128f': '2.16.840.1.101.3.4.3.27',
  'slh-dsa-shake-192s': '2.16.840.1.101.3.4.3.28',
  'slh-dsa-shake-192f': '2.16.840.1.101.3.4.3.29',
  'slh-dsa-shake-256s': '2.16.840.1.101.3.4.3.30',
  'slh-dsa-shake-256f': '2.16.840.1.101.3.4.3.31',
}

type VectorTest = Record<string, unknown> & { tcId: number }
type VectorGroup = Record<string, unknown> & {
  tgId: number
  parameterSet: string
  tests: VectorTest[]
}
type VectorProjection = {
  sourceUrl: string
  sourceSha256: string
  algorithm: string
  mode: string
  revision: string
  isSample: boolean
  selectedCases: number
  testGroups: VectorGroup[]
}
type VectorBundle = {
  schemaVersion: string
  source: { commit: string; release: string }
  files: Record<string, VectorProjection>
  bundleSha256: string
}

export interface QualificationCase {
  profile: PqcProfileId
  operation: 'keyGen' | 'decapsulation' | 'sigVer'
  tgId: number
  tcId: number
  expected: 'exact-public-key' | 'exact-shared-secret' | 'accept' | 'reject'
  sourceIsSample: boolean
  passed: true
  rejectedAt?: 'key-import' | 'verification'
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && timingSafeEqual(left, right)
}

function hex(value: unknown, field: string): Buffer {
  if (typeof value !== 'string' || !/^(?:[A-Fa-f0-9]{2})*$/.test(value)) {
    throw new Error(`VECTOR_INVALID: ${field} must be an even-length hexadecimal string.`)
  }
  return Buffer.from(value, 'hex')
}

function derLength(length: number): Buffer {
  if (length < 0x80) return Buffer.from([length])
  if (length <= 0xff) return Buffer.from([0x81, length])
  if (length <= 0xffff) return Buffer.from([0x82, length >> 8, length & 0xff])
  return Buffer.from([0x83, length >> 16, (length >> 8) & 0xff, length & 0xff])
}

function der(tag: number, ...parts: Buffer[]): Buffer {
  const content = Buffer.concat(parts)
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content])
}

function oidDer(oid: string): Buffer {
  const arcs = oid.split('.').map((part) => Number.parseInt(part, 10))
  if (arcs.length < 2 || arcs.some((arc) => !Number.isSafeInteger(arc) || arc < 0)) {
    throw new Error(`Invalid algorithm OID: ${oid}`)
  }
  const encoded: number[] = [arcs[0] * 40 + arcs[1]]
  for (const arc of arcs.slice(2)) {
    const digits = [arc & 0x7f]
    let remaining = Math.floor(arc / 128)
    while (remaining) {
      digits.unshift(0x80 | (remaining & 0x7f))
      remaining = Math.floor(remaining / 128)
    }
    encoded.push(...digits)
  }
  return der(0x06, Buffer.from(encoded))
}

function algorithmIdentifier(profile: PqcProfileId): Buffer {
  return der(0x30, oidDer(PROFILE_OIDS[profile]))
}

/** Encode a FIPS raw public key as the standardized X.509 SubjectPublicKeyInfo. */
export function encodePqcPublicKey(profileId: string, publicKey: Buffer | Uint8Array): Buffer {
  const selected = getPqcProfile(profileId)
  return der(
    0x30,
    algorithmIdentifier(selected.id),
    der(0x03, Buffer.concat([Buffer.from([0]), Buffer.from(publicKey)])),
  )
}

/** Encode a standardized raw PQC private key as PKCS#8. */
export function encodePqcPrivateKey(profileId: string, privateKey: Buffer | Uint8Array): Buffer {
  const selected = getPqcProfile(profileId)
  return der(
    0x30,
    Buffer.from([0x02, 0x01, 0x00]),
    algorithmIdentifier(selected.id),
    der(0x04, Buffer.from(privateKey)),
  )
}

/** Encode an expanded ML-KEM decapsulation key as PKCS#8 for NIST ACVP cases. */
export function encodeExpandedKemPrivateKey(profileId: string, privateKey: Buffer | Uint8Array): Buffer {
  const selected = getPqcProfile(profileId, 'kem')
  return encodePqcPrivateKey(selected.id, privateKey)
}

function deterministicKeyPair(
  profile: PqcProfileId,
  seed: Buffer,
  expectedPublicKey?: Buffer,
): { publicKey: KeyObject; privateKey: KeyObject } {
  let privateKeyBytes = seed
  if (profile.startsWith('slh-dsa-')) {
    if (!expectedPublicKey) throw new Error(`INTEROP_INVALID: ${profile} seed import requires the expected public key.`)
    const securityParameterBytes = seed.length / 3
    const publicRoot = expectedPublicKey.subarray(securityParameterBytes)
    privateKeyBytes = Buffer.concat([seed, publicRoot])
  }
  const privateKey = createPrivateKey({
    key: encodePqcPrivateKey(profile, privateKeyBytes),
    type: 'pkcs8', format: 'der',
  })
  return { privateKey, publicKey: createPublicKey(privateKey) }
}

function readVectorBundle(vectorFile: string): VectorBundle {
  const resolved = path.resolve(vectorFile)
  const stat = fs.statSync(resolved)
  if (!stat.isFile() || stat.size > MAX_VECTOR_BYTES) {
    throw new Error('VECTOR_INVALID: vector bundle must be a regular file no larger than 64 MiB.')
  }
  const bundle = JSON.parse(fs.readFileSync(resolved, 'utf8')) as VectorBundle
  if (bundle.schemaVersion !== '1.0' || bundle.source?.release !== NIST_RELEASE || bundle.source?.commit !== NIST_COMMIT) {
    throw new Error('VECTOR_INVALID: unexpected schema or unpinned NIST source revision.')
  }
  const digest = createHash('sha256').update(JSON.stringify(bundle.files)).digest('hex')
  if (digest !== bundle.bundleSha256) throw new Error('VECTOR_INTEGRITY_FAILED: bundle SHA-256 mismatch.')
  for (const [name, projection] of Object.entries(bundle.files)) {
    const count = projection.testGroups.reduce((total, group) => total + group.tests.length, 0)
    if (count !== projection.selectedCases) throw new Error(`VECTOR_INVALID: ${name} case count mismatch.`)
    if (!projection.sourceUrl.includes(`/${NIST_COMMIT}/`) || !/^[a-f0-9]{64}$/.test(projection.sourceSha256)) {
      throw new Error(`VECTOR_INVALID: ${name} lacks pinned source provenance.`)
    }
  }
  return bundle
}

function projectionSource(name: string, projection: VectorProjection, executedCases: number) {
  return {
    projection: name,
    algorithm: projection.algorithm,
    mode: projection.mode,
    revision: projection.revision,
    isSample: projection.isSample,
    sourceUrl: projection.sourceUrl,
    sourceSha256: projection.sourceSha256,
    selectedCases: projection.selectedCases,
    executedCases,
  }
}

export function runNistKnownAnswerTests(
  vectorFile = DEFAULT_VECTOR_FILE,
  provider = new OpenSslPqcProvider(),
) {
  const bundle = readVectorBundle(vectorFile)
  const tests: QualificationCase[] = []
  const executed: Record<string, number> = {}

  for (const name of ['mlKemKeyGen', 'mlDsaKeyGen', 'slhDsaKeyGen']) {
    const projection = bundle.files[name]
    executed[name] = 0
    for (const group of projection.testGroups) {
      const selected = getPqcProfile(group.parameterSet)
      for (const test of group.tests) {
        const seed = selected.family === 'ML-KEM'
          ? Buffer.concat([hex(test.d, 'd'), hex(test.z, 'z')])
          : selected.family === 'ML-DSA'
            ? hex(test.seed, 'seed')
            : Buffer.concat([hex(test.skSeed, 'skSeed'), hex(test.skPrf, 'skPrf'), hex(test.pkSeed, 'pkSeed')])
        const expectedPublic = hex(selected.family === 'ML-KEM' ? test.ek : test.pk, 'public key')
        const keyPair = deterministicKeyPair(selected.id, seed, expectedPublic)
        const actualSpki = keyPair.publicKey.export({ type: 'spki', format: 'der' })
        const expectedSpki = encodePqcPublicKey(selected.id, expectedPublic)
        seed.fill(0)
        if (!equalBytes(actualSpki, expectedSpki)) {
          throw new Error(`KAT_FAILED: ${selected.id} keyGen tg ${group.tgId} tc ${test.tcId} public key mismatch.`)
        }
        tests.push({
          profile: selected.id, operation: 'keyGen', tgId: group.tgId, tcId: test.tcId,
          expected: 'exact-public-key', sourceIsSample: projection.isSample, passed: true,
        })
        executed[name]++
      }
    }
  }

  {
    const name = 'mlKemEncapDecap'
    const projection = bundle.files[name]
    executed[name] = 0
    for (const group of projection.testGroups) {
      const selected = getPqcProfile(group.parameterSet, 'kem')
      for (const test of group.tests) {
        const privateKey = createPrivateKey({
          key: encodeExpandedKemPrivateKey(selected.id, hex(test.dk, 'dk')),
          type: 'pkcs8', format: 'der',
        })
        const actual = provider.decapsulate(selected.id, privateKey, hex(test.c, 'c'))
        const expected = hex(test.k, 'k')
        const passed = equalBytes(actual, expected)
        actual.fill(0)
        expected.fill(0)
        if (!passed) {
          throw new Error(`KAT_FAILED: ${selected.id} decapsulation tg ${group.tgId} tc ${test.tcId} secret mismatch.`)
        }
        tests.push({
          profile: selected.id, operation: 'decapsulation', tgId: group.tgId, tcId: test.tcId,
          expected: 'exact-shared-secret', sourceIsSample: projection.isSample, passed: true,
        })
        executed[name]++
      }
    }
  }

  for (const name of ['mlDsaSigVer', 'slhDsaSigVer']) {
    const projection = bundle.files[name]
    executed[name] = 0
    for (const group of projection.testGroups) {
      if (group.signatureInterface !== 'external' || group.preHash !== 'pure') {
        throw new Error(`VECTOR_INVALID: ${name} contains an unsupported signature interface.`)
      }
      const selected = getPqcProfile(group.parameterSet, 'signature')
      for (const test of group.tests) {
        const expected = test.testPassed === true
        let publicKey: KeyObject
        try {
          publicKey = createPublicKey({
            key: encodePqcPublicKey(selected.id, hex(test.pk, 'pk')),
            type: 'spki', format: 'der',
          })
        } catch (error) {
          if (expected) throw new Error(`KAT_FAILED: ${selected.id} valid public key import failed.`, { cause: error })
          tests.push({
            profile: selected.id, operation: 'sigVer', tgId: group.tgId, tcId: test.tcId,
            expected: 'reject', sourceIsSample: projection.isSample, passed: true, rejectedAt: 'key-import',
          })
          executed[name]++
          continue
        }
        const actual = provider.verify(
          selected.id,
          publicKey,
          hex(test.message, 'message'),
          hex(test.signature, 'signature'),
          hex(test.context ?? '', 'context'),
        )
        if (actual !== expected) {
          throw new Error(`KAT_FAILED: ${selected.id} sigVer tg ${group.tgId} tc ${test.tcId} expected ${expected}, got ${actual}.`)
        }
        tests.push({
          profile: selected.id, operation: 'sigVer', tgId: group.tgId, tcId: test.tcId,
          expected: expected ? 'accept' : 'reject', sourceIsSample: projection.isSample,
          passed: true, rejectedAt: expected ? undefined : 'verification',
        })
        executed[name]++
      }
    }
  }

  const summary = {
    total: tests.length,
    keyGeneration: tests.filter((test) => test.operation === 'keyGen').length,
    kemDecapsulation: tests.filter((test) => test.operation === 'decapsulation').length,
    signatureVerification: tests.filter((test) => test.operation === 'sigVer').length,
    acceptedSignatures: tests.filter((test) => test.expected === 'accept').length,
    rejectedSignatures: tests.filter((test) => test.expected === 'reject').length,
  }
  return {
    schemaVersion: '1.0',
    result: 'PASS',
    provider: provider.describe(),
    source: {
      name: 'NIST ACVP-Server',
      release: bundle.source.release,
      commit: bundle.source.commit,
      bundleSha256: bundle.bundleSha256,
      projections: Object.entries(bundle.files).map(([name, projection]) =>
        projectionSource(name, projection, executed[name])),
    },
    generatedAt: new Date().toISOString(),
    summary,
    tests,
    limitations: [
      'This is a selected offline known-answer suite, not an exhaustive ACVP validation or an ACVTS certificate.',
      'ML-KEM encapDecap and SLH-DSA projections are marked isSample=true; the report preserves that source status.',
      'ML-KEM encapsulation vectors are exercised through decapsulation because the Node API does not accept deterministic encapsulation randomness.',
      'Hedged signature generation is not compared byte-for-byte; external pure signature verification covers valid and invalid cases.',
      'Known-answer success does not establish protocol interoperability, HSM key custody, CMVP validation, or production approval.',
    ],
  }
}

export type NistKnownAnswerReport = ReturnType<typeof runNistKnownAnswerTests>

type NobleSigner = {
  lengths: { seed?: number }
  keygen: (seed: Uint8Array) => { publicKey: Uint8Array; secretKey: Uint8Array }
  sign: (message: Uint8Array, secretKey: Uint8Array, options?: { context?: Uint8Array }) => Uint8Array
  verify: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array, options?: { context?: Uint8Array }) => boolean
}

export async function runCrossImplementationTests(
  profileIds: readonly string[] = DEFAULT_INTEROP_PROFILES,
  provider = new OpenSslPqcProvider(),
) {
  const uniqueIds = [...new Set(profileIds)].map((id) => getPqcProfile(id).id)
  if (!uniqueIds.length) throw new Error('At least one explicit interoperability profile is required.')
  const [nobleKemModule, nobleDsaModule, nobleSlhModule] = await Promise.all([
    import('@noble/post-quantum/ml-kem.js'),
    import('@noble/post-quantum/ml-dsa.js'),
    import('@noble/post-quantum/slh-dsa.js'),
  ])
  const kemRegistry = {
    'ml-kem-512': nobleKemModule.ml_kem512,
    'ml-kem-768': nobleKemModule.ml_kem768,
    'ml-kem-1024': nobleKemModule.ml_kem1024,
  } as const
  const signerRegistry: Partial<Record<PqcProfileId, NobleSigner>> = {
    'ml-dsa-44': nobleDsaModule.ml_dsa44,
    'ml-dsa-65': nobleDsaModule.ml_dsa65,
    'ml-dsa-87': nobleDsaModule.ml_dsa87,
    'slh-dsa-sha2-128s': nobleSlhModule.slh_dsa_sha2_128s,
    'slh-dsa-sha2-128f': nobleSlhModule.slh_dsa_sha2_128f,
    'slh-dsa-sha2-192s': nobleSlhModule.slh_dsa_sha2_192s,
    'slh-dsa-sha2-192f': nobleSlhModule.slh_dsa_sha2_192f,
    'slh-dsa-sha2-256s': nobleSlhModule.slh_dsa_sha2_256s,
    'slh-dsa-sha2-256f': nobleSlhModule.slh_dsa_sha2_256f,
    'slh-dsa-shake-128s': nobleSlhModule.slh_dsa_shake_128s,
    'slh-dsa-shake-128f': nobleSlhModule.slh_dsa_shake_128f,
    'slh-dsa-shake-192s': nobleSlhModule.slh_dsa_shake_192s,
    'slh-dsa-shake-192f': nobleSlhModule.slh_dsa_shake_192f,
    'slh-dsa-shake-256s': nobleSlhModule.slh_dsa_shake_256s,
    'slh-dsa-shake-256f': nobleSlhModule.slh_dsa_shake_256f,
  }

  const tests = []
  for (const id of uniqueIds) {
    const selected = getPqcProfile(id)
    if (selected.kind === 'kem') {
      const kem = kemRegistry[selected.id as keyof typeof kemRegistry]
      const seed = randomBytes(64)
      const nobleKeys = kem.keygen(seed)
      const secrets: Uint8Array[] = []
      try {
        const nodeKeys = deterministicKeyPair(selected.id, seed, Buffer.from(nobleKeys.publicKey))
        const nodeSpki = nodeKeys.publicKey.export({ type: 'spki', format: 'der' })
        const nobleSpki = encodePqcPublicKey(selected.id, nobleKeys.publicKey)
        if (!equalBytes(nodeSpki, nobleSpki)) throw new Error(`INTEROP_FAILED: ${id} public keys differ.`)

        const nobleEncapsulated = kem.encapsulate(nobleKeys.publicKey)
        secrets.push(nobleEncapsulated.sharedSecret)
        const nodeOpened = provider.decapsulate(selected.id, nodeKeys.privateKey, nobleEncapsulated.cipherText)
        secrets.push(nodeOpened)
        if (!equalBytes(nobleEncapsulated.sharedSecret, nodeOpened)) {
          throw new Error(`INTEROP_FAILED: Noble encapsulation to OpenSSL decapsulation failed for ${id}.`)
        }

        const nodeEncapsulated = provider.encapsulate(selected.id, nodeKeys.publicKey)
        secrets.push(nodeEncapsulated.sharedSecret)
        const nobleOpened = kem.decapsulate(nodeEncapsulated.ciphertext, nobleKeys.secretKey)
        secrets.push(nobleOpened)
        if (!equalBytes(nodeEncapsulated.sharedSecret, nobleOpened)) {
          throw new Error(`INTEROP_FAILED: OpenSSL encapsulation to Noble decapsulation failed for ${id}.`)
        }
        tests.push({
          profile: id, family: selected.family, standard: selected.standard, passed: true as const,
          publicKeyBytes: nobleKeys.publicKey.length, publicKeysMatch: true,
          directions: ['noble-encapsulate-to-openssl-decapsulate', 'openssl-encapsulate-to-noble-decapsulate'],
          sharedSecretBytes: 32,
        })
      } finally {
        seed.fill(0)
        nobleKeys.secretKey.fill(0)
        for (const secret of secrets) secret.fill(0)
      }
      continue
    }

    const signer = signerRegistry[selected.id]
    if (!signer) throw new Error(`INTEROP_UNAVAILABLE: no pinned Noble signer for ${id}.`)
    const seedLength = signer.lengths.seed
    if (!seedLength) throw new Error(`INTEROP_UNAVAILABLE: ${id} does not expose deterministic test seed length.`)
    const seed = randomBytes(seedLength)
    const nobleKeys = signer.keygen(seed)
    try {
      const nodeKeys = deterministicKeyPair(selected.id, seed, Buffer.from(nobleKeys.publicKey))
      const nodeSpki = nodeKeys.publicKey.export({ type: 'spki', format: 'der' })
      const nobleSpki = encodePqcPublicKey(selected.id, nobleKeys.publicKey)
      if (!equalBytes(nodeSpki, nobleSpki)) throw new Error(`INTEROP_FAILED: ${id} public keys differ.`)
      const message = Buffer.from(`M2PQC cross-implementation qualification: ${id}`, 'utf8')
      const context = Buffer.from('m2pqc-interoperability-v1', 'utf8')
      const wrongContext = Buffer.from('m2pqc-wrong-context', 'utf8')

      const nodeSignature = provider.sign(id, nodeKeys.privateKey, message, context)
      if (!signer.verify(nodeSignature, message, nobleKeys.publicKey, { context })) {
        throw new Error(`INTEROP_FAILED: Noble rejected the OpenSSL signature for ${id}.`)
      }
      if (signer.verify(nodeSignature, message, nobleKeys.publicKey, { context: wrongContext })) {
        throw new Error(`INTEROP_FAILED: Noble accepted an OpenSSL signature under the wrong context for ${id}.`)
      }

      const nobleSignature = signer.sign(message, nobleKeys.secretKey, { context })
      if (!provider.verify(id, nodeKeys.publicKey, message, nobleSignature, context)) {
        throw new Error(`INTEROP_FAILED: OpenSSL rejected the Noble signature for ${id}.`)
      }
      if (provider.verify(id, nodeKeys.publicKey, message, nobleSignature, wrongContext)) {
        throw new Error(`INTEROP_FAILED: OpenSSL accepted a Noble signature under the wrong context for ${id}.`)
      }
      tests.push({
        profile: id, family: selected.family, standard: selected.standard, passed: true as const,
        publicKeyBytes: nobleKeys.publicKey.length, publicKeysMatch: true,
        opensslSignatureBytes: nodeSignature.length, nobleSignatureBytes: nobleSignature.length,
        directions: ['openssl-sign-to-noble-verify', 'noble-sign-to-openssl-verify'],
        wrongContextRejectedByBoth: true,
      })
    } finally {
      seed.fill(0)
      nobleKeys.secretKey.fill(0)
    }
  }

  return {
    schemaVersion: '1.0',
    result: 'PASS',
    generatedAt: new Date().toISOString(),
    providers: {
      primary: provider.describe(),
      oracle: {
        name: '@noble/post-quantum',
        version: '0.8.1',
        dependencyScope: 'development-only',
        independentImplementation: true,
        independentlyAudited: false,
        productionProvider: false,
      },
    },
    summary: {
      profiles: tests.length,
      mlKemProfiles: tests.filter((test) => test.family === 'ML-KEM').length,
      mlDsaProfiles: tests.filter((test) => test.family === 'ML-DSA').length,
      slhDsaProfiles: tests.filter((test) => test.family === 'SLH-DSA').length,
      twoWayOperations: tests.length * 2,
    },
    tests,
    limitations: [
      'Noble is a development-only interoperability oracle, not a production provider or a substitute for a reviewed HSM/KMS.',
      'The pinned Noble release states that it has not been independently audited; no constant-time or CMVP claim is made.',
      'The default matrix covers every ML-KEM and ML-DSA profile plus representative SHA2 and SHAKE SLH-DSA profiles; all SLH-DSA profiles are covered by known-answer tests.',
      'Two-way primitive interoperability does not qualify a complete protocol, application integration, relying-party deployment, or production rollout.',
    ],
  }
}

export type CrossImplementationReport = Awaited<ReturnType<typeof runCrossImplementationTests>>

export function writeQualificationArtifacts(
  outDir: string,
  reports: { knownAnswer?: NistKnownAnswerReport; interoperability?: CrossImplementationReport },
): string[] {
  const outputs: Array<[string, unknown]> = []
  if (reports.knownAnswer) outputs.push(['nist-kat.json', reports.knownAnswer])
  if (reports.interoperability) outputs.push(['interoperability.json', reports.interoperability])
  if (reports.knownAnswer && reports.interoperability) {
    outputs.push(['qualification-summary.json', {
      schemaVersion: '1.0',
      result: 'PASS',
      generatedAt: new Date().toISOString(),
      knownAnswer: reports.knownAnswer.summary,
      interoperability: reports.interoperability.summary,
      productionApproval: false,
      cmvpValidationClaim: 'none',
      hsmKeyCustodyClaim: 'none',
    }])
  }
  if (!outputs.length) throw new Error('At least one qualification report is required.')
  fs.mkdirSync(outDir, { recursive: true })
  const temporaryDir = fs.mkdtempSync(path.join(outDir, '.qualification-'))
  try {
    for (const [name, value] of outputs) {
      const temporaryPath = path.join(temporaryDir, name)
      fs.writeFileSync(temporaryPath, `${JSON.stringify(value, null, 2)}\n`, {
        encoding: 'utf8', mode: 0o600, flag: 'wx',
      })
      fs.renameSync(temporaryPath, path.join(outDir, name))
    }
  } finally {
    fs.rmSync(temporaryDir, { recursive: true, force: true })
  }
  return outputs.map(([name]) => path.join(outDir, name))
}
