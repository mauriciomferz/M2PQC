import crypto, {
  createHash,
  generateKeyPairSync,
  sign,
  timingSafeEqual,
  verify,
  type KeyObject,
} from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import type { Finding, ScanReport } from './types.js'

export type PqcKind = 'kem' | 'signature'
export type PqcFamily = 'ML-KEM' | 'ML-DSA' | 'SLH-DSA'
export type PqcStandard = 'FIPS 203' | 'FIPS 204' | 'FIPS 205'
export type PqcProfileId =
  | 'ml-kem-512' | 'ml-kem-768' | 'ml-kem-1024'
  | 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87'
  | `slh-dsa-${'sha2' | 'shake'}-${'128' | '192' | '256'}${'s' | 'f'}`

export interface PqcProfile {
  id: PqcProfileId
  family: PqcFamily
  kind: PqcKind
  standard: PqcStandard
  securityCategory: 1 | 2 | 3 | 5
  standardUrl: string
}

export interface GeneratedPqcKeyPair {
  profile: PqcProfile
  publicKey: KeyObject
  privateKey: KeyObject
}

export interface KemEncapsulation {
  ciphertext: Buffer
  sharedSecret: Buffer
}

export interface PqcSelfTest {
  profile: string
  family: PqcFamily
  standard: PqcStandard
  kind: PqcKind
  passed: true
  publicKeyBytes: number
  signatureBytes?: number
  ciphertextBytes?: number
  sharedSecretBytes?: number
  validRoundTrip: true
  tamperRejected: true
  wrongContextRejected?: true
}

export interface MigrationPlanOptions {
  kemProfile?: string
  signatureProfile?: string
  backupSignatureProfile?: string
}

export interface MigrationItem {
  findingId: string
  file: string
  line: number
  owner: string
  environment: string
  sourceAlgorithm: string
  sourcePrimitive: string
  action: 'replace' | 'review'
  targetProfile: string | null
  targetStandard: PqcStandard | null
  alternativeProfiles: string[]
  interoperability: 'requires-relying-party-qualification' | 'manual-classification-required'
  requiredSteps: string[]
}

const STANDARD_URLS = {
  'FIPS 203': 'https://csrc.nist.gov/pubs/fips/203/final',
  'FIPS 204': 'https://csrc.nist.gov/pubs/fips/204/final',
  'FIPS 205': 'https://csrc.nist.gov/pubs/fips/205/final',
} as const

function profile(
  id: PqcProfileId,
  family: PqcFamily,
  kind: PqcKind,
  standard: PqcStandard,
  securityCategory: 1 | 2 | 3 | 5,
): PqcProfile {
  return Object.freeze({ id, family, kind, standard, securityCategory, standardUrl: STANDARD_URLS[standard] })
}

export const PQC_PROFILES: readonly PqcProfile[] = Object.freeze([
  profile('ml-kem-512', 'ML-KEM', 'kem', 'FIPS 203', 1),
  profile('ml-kem-768', 'ML-KEM', 'kem', 'FIPS 203', 3),
  profile('ml-kem-1024', 'ML-KEM', 'kem', 'FIPS 203', 5),
  profile('ml-dsa-44', 'ML-DSA', 'signature', 'FIPS 204', 2),
  profile('ml-dsa-65', 'ML-DSA', 'signature', 'FIPS 204', 3),
  profile('ml-dsa-87', 'ML-DSA', 'signature', 'FIPS 204', 5),
  ...(['128', '192', '256'] as const).flatMap((bits) => {
    const category = bits === '128' ? 1 : bits === '192' ? 3 : 5
    return (['sha2', 'shake'] as const).flatMap((hash) => (['s', 'f'] as const).map((speed) =>
      profile(`slh-dsa-${hash}-${bits}${speed}` as PqcProfileId, 'SLH-DSA', 'signature', 'FIPS 205', category),
    ))
  }),
])

export const DEFAULT_KEM_PROFILE = 'ml-kem-768'
export const DEFAULT_SIGNATURE_PROFILE = 'ml-dsa-65'
export const DEFAULT_BACKUP_SIGNATURE_PROFILE = 'slh-dsa-sha2-128s'
export const DEFAULT_SELF_TEST_PROFILES = Object.freeze([
  DEFAULT_KEM_PROFILE,
  DEFAULT_SIGNATURE_PROFILE,
  DEFAULT_BACKUP_SIGNATURE_PROFILE,
])

const MAX_MESSAGE_BYTES = 16 * 1024 * 1024
const MAX_CIPHERTEXT_BYTES = 64 * 1024
const MAX_CONTEXT_BYTES = 255

export function getPqcProfile(id: string, expectedKind?: PqcKind): PqcProfile {
  const normalized = id.trim().toLowerCase().replaceAll('_', '-')
  const selected = PQC_PROFILES.find((candidate) => candidate.id === normalized)
  if (!selected) throw new Error(`PROFILE_NOT_ALLOWED: ${id} is not an approved FIPS 203/204/205 profile.`)
  if (expectedKind && selected.kind !== expectedKind) {
    throw new Error(`PROFILE_KIND_MISMATCH: ${id} is a ${selected.kind} profile, not ${expectedKind}.`)
  }
  return selected
}

function bytes(value: Buffer | Uint8Array, name: string, maximum = MAX_MESSAGE_BYTES): Buffer {
  const result = Buffer.from(value)
  if (result.length > maximum) throw new Error(`${name}_TOO_LARGE: ${maximum} byte limit exceeded.`)
  return result
}

function contextBytes(context: Buffer | Uint8Array = new Uint8Array()): Buffer {
  return bytes(context, 'CONTEXT', MAX_CONTEXT_BYTES)
}

function assertKey(key: KeyObject, selected: PqcProfile, type: 'public' | 'private'): void {
  if (key.type !== type || key.asymmetricKeyType !== selected.id) {
    throw new Error(`KEY_PROFILE_MISMATCH: expected a ${type} ${selected.id} key.`)
  }
}

export class OpenSslPqcProvider {
  readonly name = 'Node.js crypto / OpenSSL'
  readonly softwareDevelopmentOnly = true
  readonly cmvpValidationClaim = 'none'

  constructor() {
    const [major, minor] = process.versions.node.split('.').map((part) => Number.parseInt(part, 10))
    const supportedNode = major > 24 || (major === 24 && minor >= 7)
    const supportedProvider = typeof process.versions.openssl === 'string'
      && typeof crypto.encapsulate === 'function'
      && typeof crypto.decapsulate === 'function'
    if (!supportedNode || !supportedProvider) {
      throw new Error(
        'PROVIDER_UNAVAILABLE: PQC agility requires Node.js 24.7+ with an OpenSSL provider supporting '
        + 'FIPS 203/204/205. No alternative provider or classical fallback was selected.',
      )
    }
  }

  describe() {
    return {
      name: this.name,
      node: process.versions.node,
      openssl: process.versions.openssl,
      softwareDevelopmentOnly: this.softwareDevelopmentOnly,
      cmvpValidationClaim: this.cmvpValidationClaim,
      note: 'Standardized algorithm support is not a FIPS CMVP validation claim or HSM key-custody boundary.',
    }
  }

  generateKeyPair(profileId: string): GeneratedPqcKeyPair {
    const selected = getPqcProfile(profileId)
    let keyPair: { publicKey: KeyObject; privateKey: KeyObject }
    try {
      // Node's overload declarations cannot represent the full standardized-PQC union.
      keyPair = Reflect.apply(generateKeyPairSync, undefined, [selected.id]) as {
        publicKey: KeyObject
        privateKey: KeyObject
      }
    } catch (error) {
      throw new Error(
        `PROVIDER_UNAVAILABLE: Node ${process.versions.node} / OpenSSL ${process.versions.openssl ?? 'unknown'} `
        + `could not generate ${selected.id}. Install a provider with explicit ${selected.standard} support; `
        + 'no algorithm substitution was made.',
        { cause: error },
      )
    }
    assertKey(keyPair.publicKey, selected, 'public')
    assertKey(keyPair.privateKey, selected, 'private')
    return { profile: selected, publicKey: keyPair.publicKey, privateKey: keyPair.privateKey }
  }

  sign(profileId: string, privateKey: KeyObject, message: Buffer | Uint8Array, context?: Buffer | Uint8Array): Buffer {
    const selected = getPqcProfile(profileId, 'signature')
    assertKey(privateKey, selected, 'private')
    return sign(null, bytes(message, 'MESSAGE'), { key: privateKey, context: contextBytes(context) })
  }

  verify(
    profileId: string,
    publicKey: KeyObject,
    message: Buffer | Uint8Array,
    signature: Buffer | Uint8Array,
    context?: Buffer | Uint8Array,
  ): boolean {
    const selected = getPqcProfile(profileId, 'signature')
    assertKey(publicKey, selected, 'public')
    const data = bytes(message, 'MESSAGE')
    const signatureBytes = bytes(signature, 'SIGNATURE', MAX_CIPHERTEXT_BYTES)
    const separation = contextBytes(context)
    try {
      return verify(null, data, { key: publicKey, context: separation }, signatureBytes)
    } catch {
      return false
    }
  }

  encapsulate(profileId: string, publicKey: KeyObject): KemEncapsulation {
    const selected = getPqcProfile(profileId, 'kem')
    assertKey(publicKey, selected, 'public')
    const result = crypto.encapsulate(publicKey)
    return { ciphertext: Buffer.from(result.ciphertext), sharedSecret: Buffer.from(result.sharedKey) }
  }

  decapsulate(profileId: string, privateKey: KeyObject, ciphertext: Buffer | Uint8Array): Buffer {
    const selected = getPqcProfile(profileId, 'kem')
    assertKey(privateKey, selected, 'private')
    return Buffer.from(crypto.decapsulate(privateKey, bytes(ciphertext, 'CIPHERTEXT', MAX_CIPHERTEXT_BYTES)))
  }
}

export function createSignatureOperations(profileId: string, provider = new OpenSslPqcProvider()) {
  const selected = getPqcProfile(profileId, 'signature')
  return Object.freeze({
    profile: selected,
    generateKeyPair: () => provider.generateKeyPair(selected.id),
    sign: (key: KeyObject, message: Buffer | Uint8Array, context?: Buffer | Uint8Array) =>
      provider.sign(selected.id, key, message, context),
    verify: (key: KeyObject, message: Buffer | Uint8Array, signature: Buffer | Uint8Array, context?: Buffer | Uint8Array) =>
      provider.verify(selected.id, key, message, signature, context),
  })
}

export function createKemOperations(profileId: string, provider = new OpenSslPqcProvider()) {
  const selected = getPqcProfile(profileId, 'kem')
  return Object.freeze({
    profile: selected,
    generateKeyPair: () => provider.generateKeyPair(selected.id),
    encapsulate: (key: KeyObject) => provider.encapsulate(selected.id, key),
    decapsulate: (key: KeyObject, ciphertext: Buffer | Uint8Array) => provider.decapsulate(selected.id, key, ciphertext),
  })
}

function secretsEqual(left: Buffer, right: Buffer): boolean {
  return left.length === right.length && timingSafeEqual(left, right)
}

export function runPqcSelfTest(
  profileIds: readonly string[] = DEFAULT_SELF_TEST_PROFILES,
  provider = new OpenSslPqcProvider(),
) {
  const uniqueIds = [...new Set(profileIds)]
  if (!uniqueIds.length) throw new Error('At least one explicit PQC profile is required.')
  const tests = uniqueIds.map((id): PqcSelfTest => {
    const selected = getPqcProfile(id)
    const keyPair = provider.generateKeyPair(selected.id)
    const publicKeyBytes = keyPair.publicKey.export({ type: 'spki', format: 'der' }).length
    if (selected.kind === 'signature') {
      const message = Buffer.from(`M2PQC ${selected.id} provider self-test`, 'utf8')
      const context = Buffer.from('m2pqc-agility-self-test-v1', 'utf8')
      const signature = provider.sign(selected.id, keyPair.privateKey, message, context)
      const valid = provider.verify(selected.id, keyPair.publicKey, message, signature, context)
      const alteredMessage = Buffer.from(message)
      alteredMessage[0] ^= 1
      const alteredSignature = Buffer.from(signature)
      alteredSignature[0] ^= 1
      const messageRejected = !provider.verify(selected.id, keyPair.publicKey, alteredMessage, signature, context)
      const signatureRejected = !provider.verify(selected.id, keyPair.publicKey, message, alteredSignature, context)
      const wrongContextRejected = !provider.verify(
        selected.id, keyPair.publicKey, message, signature, Buffer.from('wrong-context', 'utf8'),
      )
      if (!valid || !messageRejected || !signatureRejected || !wrongContextRejected) {
        throw new Error(`PQC_SELF_TEST_FAILED: ${selected.id} signature verification or negative test failed.`)
      }
      return {
        profile: selected.id, family: selected.family, standard: selected.standard, kind: selected.kind,
        passed: true, publicKeyBytes, signatureBytes: signature.length, validRoundTrip: true,
        tamperRejected: messageRejected && signatureRejected, wrongContextRejected,
      }
    }

    const encapsulated = provider.encapsulate(selected.id, keyPair.publicKey)
    const opened = provider.decapsulate(selected.id, keyPair.privateKey, encapsulated.ciphertext)
    const valid = secretsEqual(encapsulated.sharedSecret, opened)
    const alteredCiphertext = Buffer.from(encapsulated.ciphertext)
    alteredCiphertext[0] ^= 1
    const altered = provider.decapsulate(selected.id, keyPair.privateKey, alteredCiphertext)
    const tamperRejected = !secretsEqual(encapsulated.sharedSecret, altered)
    encapsulated.sharedSecret.fill(0)
    opened.fill(0)
    altered.fill(0)
    if (!valid || !tamperRejected) {
      throw new Error(`PQC_SELF_TEST_FAILED: ${selected.id} KEM round trip or negative test failed.`)
    }
    return {
      profile: selected.id, family: selected.family, standard: selected.standard, kind: selected.kind,
      passed: true, publicKeyBytes, ciphertextBytes: encapsulated.ciphertext.length,
      sharedSecretBytes: 32, validRoundTrip: true, tamperRejected,
    }
  })
  return {
    schemaVersion: '1.0',
    result: 'PASS',
    provider: provider.describe(),
    generatedAt: new Date().toISOString(),
    tests,
    limitations: [
      'Self-tests exercise the local maintained provider; they are not NIST known-answer or cross-implementation vectors.',
      'Software keys are ephemeral test keys, not HSM-backed production keys.',
      'A passing self-test does not establish protocol, relying-party, or CMVP compliance.',
    ],
  }
}

function signatureSteps(): string[] {
  return [
    'Introduce the explicit standardized algorithm identifier and a domain-separation context.',
    'Deploy and verify actual relying-party support before disabling classical verification.',
    'Run classical and PQC verification side by side only during an approved migration window; never fall back silently.',
    'Re-sign only after provenance and artifact integrity are re-established; retain historical verification evidence.',
  ]
}

function kemSteps(): string[] {
  return [
    'Replace direct public-key encryption or key exchange with a reviewed ML-KEM, KDF, and AEAD protocol construction.',
    'Re-establish session keys or re-encrypt stored data; classical and PQC private keys cannot be converted.',
    'Test public-key/ciphertext size limits, implicit-rejection behavior, ciphertext authentication, and rollback handling.',
    'Qualify both communicating parties before removing the classical path; never fall back silently.',
  ]
}

function reviewSteps(): string[] {
  return [
    'Split mixed dependency or unknown-purpose evidence into individually owned signature and key-establishment uses.',
    'Select an explicit FIPS 203/204/205 profile only after protocol and relying-party capabilities are known.',
  ]
}

export function createMigrationPlan(report: ScanReport, options: MigrationPlanOptions = {}) {
  if (!report || !Array.isArray(report.findings)) throw new Error('A valid M2PQC report with findings is required.')
  const kem = getPqcProfile(options.kemProfile ?? DEFAULT_KEM_PROFILE, 'kem')
  const signature = getPqcProfile(options.signatureProfile ?? DEFAULT_SIGNATURE_PROFILE, 'signature')
  const backup = getPqcProfile(options.backupSignatureProfile ?? DEFAULT_BACKUP_SIGNATURE_PROFILE, 'signature')
  if (signature.family !== 'ML-DSA') throw new Error('Primary signature migration requires an explicit FIPS 204 ML-DSA profile.')
  if (backup.family !== 'SLH-DSA') throw new Error('Backup signature migration requires an explicit FIPS 205 SLH-DSA profile.')

  const migrations = report.findings
    .filter((finding) => finding.quantumRisk === 'VULNERABLE' && finding.kind !== 'secret')
    .map((finding): MigrationItem => {
      const base = {
        findingId: finding.id,
        file: finding.file,
        line: finding.line,
        owner: finding.owner,
        environment: finding.environment,
        sourceAlgorithm: finding.algorithm ?? 'unknown',
        sourcePrimitive: finding.primitive ?? 'unknown',
        alternativeProfiles: [] as string[],
      }
      const mixedDependency = finding.kind === 'dependency' || (finding.algorithm?.includes(',') ?? false)
      if (mixedDependency) {
        return {
          ...base, action: 'review', targetProfile: null, targetStandard: null,
          interoperability: 'manual-classification-required', requiredSteps: reviewSteps(),
        }
      }
      if (finding.primitive === 'signature') {
        return {
          ...base, action: 'replace', targetProfile: signature.id, targetStandard: signature.standard,
          alternativeProfiles: [backup.id], interoperability: 'requires-relying-party-qualification',
          requiredSteps: signatureSteps(),
        }
      }
      if (['pke', 'kex', 'key-exchange', 'key-encapsulation', 'key-agreement'].includes(finding.primitive ?? '')) {
        return {
          ...base, action: 'replace', targetProfile: kem.id, targetStandard: kem.standard,
          interoperability: 'requires-relying-party-qualification', requiredSteps: kemSteps(),
        }
      }
      return {
        ...base, action: 'review', targetProfile: null, targetStandard: null,
        interoperability: 'manual-classification-required', requiredSteps: reviewSteps(),
      }
    })

  const digest = createHash('sha256').update(JSON.stringify({
    reportSchema: report.schemaVersion,
    service: report.context?.service,
    scanCompletedAt: report.scan?.completedAt,
    kem: kem.id,
    signature: signature.id,
    backup: backup.id,
    migrations,
  })).digest('hex')
  return {
    schemaVersion: '1.0',
    planId: `m2pqc-agility-${digest}`,
    generatedAt: new Date().toISOString(),
    service: report.context?.service ?? 'unknown',
    sourceReport: {
      schemaVersion: report.schemaVersion,
      completedAt: report.scan?.completedAt ?? 'unknown',
      findings: report.findings.length,
    },
    selectedProfiles: { kem: kem.id, signature: signature.id, backupSignature: backup.id },
    summary: {
      replace: migrations.filter((item) => item.action === 'replace').length,
      review: migrations.filter((item) => item.action === 'review').length,
      fips203: migrations.filter((item) => item.targetStandard === 'FIPS 203').length,
      fips204: migrations.filter((item) => item.targetStandard === 'FIPS 204').length,
    },
    migrations,
    policy: {
      silentClassicalFallback: false,
      automaticSourceRewrite: false,
      automaticProductionCutover: false,
      privateKeyConversion: false,
    },
    limitations: [
      'This is a source-evidence migration plan, not proof of runtime reachability or interoperability.',
      'ML-KEM replaces key-establishment protocols, not arbitrary RSA encryption call sites.',
      'SLH-DSA is an alternative signature profile, not a composite or proprietary hybrid signature.',
      'Every replacement requires protocol, provider, key-custody, and actual relying-party qualification.',
    ],
  }
}

export type MigrationPlan = ReturnType<typeof createMigrationPlan>
export type PqcSelfTestReport = ReturnType<typeof runPqcSelfTest>

export function writeAgilityArtifacts(
  outDir: string,
  plan: MigrationPlan,
  selfTest: PqcSelfTestReport,
): string[] {
  const outputs: Array<[string, unknown]> = [
    ['agility-plan.json', plan],
    ['agility-self-test.json', selfTest],
  ]
  fs.mkdirSync(outDir, { recursive: true })
  const temporaryDir = fs.mkdtempSync(path.join(outDir, '.agility-'))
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

export function findingTargets(plan: MigrationPlan, finding: Finding): MigrationItem | undefined {
  return plan.migrations.find((item) => item.findingId === finding.id)
}
