import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import {
  slh_dsa_sha2_128s, slh_dsa_sha2_128f, slh_dsa_sha2_192s, slh_dsa_sha2_192f, slh_dsa_sha2_256s, slh_dsa_sha2_256f,
  slh_dsa_shake_128s, slh_dsa_shake_128f, slh_dsa_shake_192s, slh_dsa_shake_192f, slh_dsa_shake_256s, slh_dsa_shake_256f,
} from '@noble/post-quantum/slh-dsa.js'
import type { ParsedCertificate } from './x509.js'

interface DsaOracle { verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean }

const oracles: Record<string, DsaOracle> = {
  'ml-dsa-44': ml_dsa44, 'ml-dsa-65': ml_dsa65, 'ml-dsa-87': ml_dsa87,
  'slh-dsa-sha2-128s': slh_dsa_sha2_128s, 'slh-dsa-sha2-128f': slh_dsa_sha2_128f,
  'slh-dsa-sha2-192s': slh_dsa_sha2_192s, 'slh-dsa-sha2-192f': slh_dsa_sha2_192f,
  'slh-dsa-sha2-256s': slh_dsa_sha2_256s, 'slh-dsa-sha2-256f': slh_dsa_sha2_256f,
  'slh-dsa-shake-128s': slh_dsa_shake_128s, 'slh-dsa-shake-128f': slh_dsa_shake_128f,
  'slh-dsa-shake-192s': slh_dsa_shake_192s, 'slh-dsa-shake-192f': slh_dsa_shake_192f,
  'slh-dsa-shake-256s': slh_dsa_shake_256s, 'slh-dsa-shake-256f': slh_dsa_shake_256f,
}

export function verifyWithNoble(certificate: ParsedCertificate, issuer: ParsedCertificate): boolean {
  if (!certificate.signatureAlgorithm.pqc || certificate.signatureAlgorithm.id !== issuer.publicKeyAlgorithm.id) return false
  const oracle = oracles[certificate.signatureAlgorithm.id]
  try {
    return oracle.verify(certificate.signature, certificate.tbsDer, issuer.subjectPublicKey)
  } catch {
    return false
  }
}
