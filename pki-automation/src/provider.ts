import {
  createPublicKey, generateKeyPairSync, sign as nodeSign, verify as nodeVerify,
  type KeyObject,
} from 'node:crypto'
import { algorithmForId, type AlgorithmProfile, type SignatureAlgorithm } from './algorithms.js'

export interface SigningKey {
  algorithm: SignatureAlgorithm
  privateKey: KeyObject
  publicKey: KeyObject
}

export interface SignatureProvider {
  readonly name: string
  generate(algorithm: SignatureAlgorithm): SigningKey
  sign(algorithm: SignatureAlgorithm, privateKey: KeyObject, data: Buffer): Buffer
  verify(algorithm: SignatureAlgorithm, publicKey: KeyObject, data: Buffer, signature: Buffer): boolean
  publicFromSpki(algorithm: SignatureAlgorithm, spki: Buffer): KeyObject
}

function assertKey(profile: AlgorithmProfile, key: KeyObject, type: 'public' | 'private', enforceCurve = false): void {
  if (key.type !== type) throw new Error('KEY_TYPE_MISMATCH')
  const expected = profile.id.startsWith('rsa-') ? 'rsa' : profile.id.startsWith('ecdsa-') ? 'ec' : profile.id
  if (key.asymmetricKeyType !== expected) throw new Error(`KEY_ALGORITHM_MISMATCH: ${key.asymmetricKeyType} != ${expected}`)
  if (enforceCurve && profile.id.startsWith('ecdsa-')) {
    const curve = profile.id === 'ecdsa-p256-sha256' ? 'prime256v1' : profile.id === 'ecdsa-p384-sha384' ? 'secp384r1' : 'secp521r1'
    if (key.asymmetricKeyDetails?.namedCurve !== curve) throw new Error(`KEY_CURVE_MISMATCH: ${key.asymmetricKeyDetails?.namedCurve} != ${curve}`)
  }
}

function digestFor(profile: AlgorithmProfile): 'sha1' | 'sha256' | 'sha384' | 'sha512' | null {
  if (profile.pqc || profile.id === 'ed25519') return null
  if (profile.id.endsWith('-sha1')) return 'sha1'
  if (profile.id.endsWith('-sha384')) return 'sha384'
  if (profile.id.endsWith('-sha512')) return 'sha512'
  return 'sha256'
}

export class OpenSslProvider implements SignatureProvider {
  readonly name = 'Node.js crypto / OpenSSL'

  generate(algorithm: SignatureAlgorithm): SigningKey {
    const profile = algorithmForId(algorithm)
    if (profile.verifyOnly) throw new Error(`ALGORITHM_VERIFY_ONLY: ${algorithm}`)
    let pair: { publicKey: KeyObject; privateKey: KeyObject }
    try {
      const options = algorithm === 'rsa-sha256' ? { modulusLength: 3072 }
        : algorithm === 'ecdsa-p256-sha256' ? { namedCurve: 'prime256v1' } : undefined
      pair = options
        ? Reflect.apply(generateKeyPairSync, undefined, [algorithm === 'rsa-sha256' ? 'rsa' : 'ec', options]) as typeof pair
        : Reflect.apply(generateKeyPairSync, undefined, [algorithm]) as typeof pair
    } catch (error) {
      throw new Error(`PROVIDER_UNAVAILABLE: ${algorithm}`, { cause: error })
    }
    assertKey(profile, pair.publicKey, 'public')
    assertKey(profile, pair.privateKey, 'private')
    return { algorithm, ...pair }
  }

  sign(algorithm: SignatureAlgorithm, privateKey: KeyObject, data: Buffer): Buffer {
    const profile = algorithmForId(algorithm)
    if (profile.verifyOnly) throw new Error(`ALGORITHM_VERIFY_ONLY: ${algorithm}`)
    assertKey(profile, privateKey, 'private')
    const digest = digestFor(profile)
    return nodeSign(digest, data, privateKey)
  }

  verify(algorithm: SignatureAlgorithm, publicKey: KeyObject, data: Buffer, signature: Buffer): boolean {
    try {
      const profile = algorithmForId(algorithm)
      assertKey(profile, publicKey, 'public')
      const digest = digestFor(profile)
      return nodeVerify(digest, data, publicKey, signature)
    } catch {
      return false
    }
  }

  publicFromSpki(algorithm: SignatureAlgorithm, spki: Buffer): KeyObject {
    const profile = algorithmForId(algorithm)
    const key = createPublicKey({ key: spki, format: 'der', type: 'spki' })
    assertKey(profile, key, 'public', true)
    return key
  }
}

export function assertProvider(profile: SignatureAlgorithm): OpenSslProvider {
  const provider = new OpenSslProvider()
  const pair = provider.generate(profile)
  const probe = Buffer.from(`M2PQC provider probe: ${profile}`)
  const signature = provider.sign(profile, pair.privateKey, probe)
  if (!provider.verify(profile, pair.publicKey, probe, signature)) throw new Error('PROVIDER_SELF_TEST_FAILED')
  const altered = Buffer.from(probe)
  altered[0] ^= 1
  if (provider.verify(profile, pair.publicKey, altered, signature)) throw new Error('PROVIDER_TAMPER_TEST_FAILED')
  return provider
}
