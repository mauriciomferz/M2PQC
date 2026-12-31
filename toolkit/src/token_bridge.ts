import { createPrivateKey, createPublicKey, sign, verify, type KeyObject } from 'node:crypto'
import { encodePqcPrivateKey } from './qualification.js'

const PROFILE = 'ml-dsa-65'
const CONTEXT = Buffer.from('m2pqc.token.pqc.v1', 'utf8')
const MAX_REQUEST_BYTES = 64 * 1024
const MAX_MESSAGE_BYTES = 16 * 1024

function exact(value: unknown, fields: readonly string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Object required.')
  const result = value as Record<string, unknown>
  const keys = Object.keys(result).sort()
  if (JSON.stringify(keys) !== JSON.stringify([...fields].sort())) throw new Error('Unexpected fields.')
  return result
}

function decode(value: unknown, expectedLength?: number): Buffer {
  if (typeof value !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new Error('Canonical base64 required.')
  }
  const result = Buffer.from(value, 'base64')
  if (result.toString('base64') !== value) throw new Error('Canonical base64 required.')
  if (expectedLength !== undefined && result.length !== expectedLength) throw new Error('Unexpected byte length.')
  return result
}

function privateKey(seed: Buffer): KeyObject {
  const key = createPrivateKey({ key: encodePqcPrivateKey(PROFILE, seed), format: 'der', type: 'pkcs8' })
  if (key.asymmetricKeyType !== PROFILE) throw new Error('Unexpected key profile.')
  return key
}

function publicKey(der: Buffer): KeyObject {
  const key = createPublicKey({ key: der, format: 'der', type: 'spki' })
  if (key.asymmetricKeyType !== PROFILE) throw new Error('Unexpected key profile.')
  return key
}

async function main(): Promise<void> {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of process.stdin) {
    const data = Buffer.from(chunk)
    size += data.length
    if (size > MAX_REQUEST_BYTES) throw new Error('Request too large.')
    chunks.push(data)
  }
  const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Object required.')
  const operation = (parsed as Record<string, unknown>).operation
  if (operation === 'public' || operation === 'sign') {
    const fields = operation === 'public' ? ['operation', 'seed'] : ['operation', 'seed', 'message', 'context']
    const input = exact(parsed, fields)
    const seed = decode(input.seed, 32)
    try {
      const privateKey = privateKeyFromSeed(seed)
      const publicKey = createPublicKey(privateKey).export({ type: 'spki', format: 'der' })
      if (operation === 'public') {
        process.stdout.write(`${JSON.stringify({ publicKey: publicKey.toString('base64') })}\n`)
        return
      }
      const message = decode(input.message)
      if (message.length > MAX_MESSAGE_BYTES || !decode(input.context, CONTEXT.length).equals(CONTEXT)) {
        throw new Error('Invalid signing input.')
      }
      const signature = sign(null, message, { key: privateKey, context: CONTEXT })
      if (signature.length !== 3309) throw new Error('Unexpected signature length.')
      process.stdout.write(`${JSON.stringify({ publicKey: publicKey.toString('base64'), signature: signature.toString('base64') })}\n`)
    } finally {
      seed.fill(0)
    }
    return
  }
  if (operation === 'verify') {
    const input = exact(parsed, [
      'operation', 'publicKey', 'message', 'signature', 'context',
    ])
    const message = decode(input.message)
    const signature = decode(input.signature, 3309)
    const key = publicKey(decode(input.publicKey, 1974))
    if (message.length > MAX_MESSAGE_BYTES || !decode(input.context, CONTEXT.length).equals(CONTEXT)) {
      throw new Error('Invalid verification input.')
    }
    let valid = false
    try {
      valid = verify(null, message, { key, context: CONTEXT }, signature)
    } catch {
      valid = false
    }
    process.stdout.write(`${JSON.stringify({ valid })}\n`)
    return
  }
  throw new Error('Unknown operation.')
}

// Kept separate so every accepted seed follows exactly one key-construction path.
function privateKeyFromSeed(seed: Buffer): KeyObject {
  return privateKey(seed)
}

main().catch(() => {
  process.stderr.write('ML-DSA bridge rejected the request.\n')
  process.exitCode = 1
})
