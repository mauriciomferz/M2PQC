import crypto from 'node:crypto'
import jwt from 'jsonwebtoken'

export function issueToken(privateKey, payload) {
  return jwt.sign(payload, privateKey, { algorithm: 'RS256' })
}

export function legacyDigest(value) {
  return crypto.createHash('sha1').update(value).digest('hex')
}

// Synthetic credential used only to prove redaction in automated tests.
export const serviceApiKey = 'M2PQC_DEMO_FAKE_NOT_USABLE_0123456789abcdef'

export function storePqcSession(response, token) {
  const algorithm = 'ML-DSA-65'
  response.cookie('session', token, { httpOnly: true, secure: true })
  return algorithm
}
