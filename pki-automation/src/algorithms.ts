export type ClassicalAlgorithm = 'rsa-sha256' | 'rsa-sha1' | 'rsa-sha384' | 'rsa-sha512'
  | 'ecdsa-p256-sha256' | 'ecdsa-p384-sha384' | 'ecdsa-p521-sha512' | 'ed25519'
export type PqcAlgorithm = 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87'
  | `slh-dsa-${'sha2' | 'shake'}-${'128' | '192' | '256'}${'s' | 'f'}`
export type SignatureAlgorithm = ClassicalAlgorithm | PqcAlgorithm

export interface AlgorithmProfile {
  id: SignatureAlgorithm
  oid: string
  standard: string
  family: 'classical' | 'ML-DSA' | 'SLH-DSA'
  publicKeyBytes?: number
  signatureBytes?: number
  pqc: boolean
  /** Legacy algorithms can be decoded and verified, but never generated or issued. */
  verifyOnly?: boolean
}

const mlDsa = (id: 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87', suffix: number, publicKeyBytes: number, signatureBytes: number): AlgorithmProfile => ({
  id, oid: `2.16.840.1.101.3.4.3.${suffix}`, standard: 'FIPS 204 / RFC 9881', family: 'ML-DSA', publicKeyBytes, signatureBytes, pqc: true,
})

const slhSizes: Record<string, [number, number]> = {
  '128s': [32, 7856], '128f': [32, 17088], '192s': [48, 16224],
  '192f': [48, 35664], '256s': [64, 29792], '256f': [64, 49856],
}

const slhDsa = (hash: 'sha2' | 'shake', bits: '128' | '192' | '256', speed: 's' | 'f', suffix: number): AlgorithmProfile => {
  const id = `slh-dsa-${hash}-${bits}${speed}` as PqcAlgorithm
  const [publicKeyBytes, signatureBytes] = slhSizes[`${bits}${speed}`]
  return { id, oid: `2.16.840.1.101.3.4.3.${suffix}`, standard: 'FIPS 205 / RFC 9909', family: 'SLH-DSA', publicKeyBytes, signatureBytes, pqc: true }
}

export const ALGORITHMS: readonly AlgorithmProfile[] = Object.freeze([
  { id: 'rsa-sha256', oid: '1.2.840.113549.1.1.11', standard: 'RFC 8017', family: 'classical', pqc: false },
  { id: 'rsa-sha1', oid: '1.2.840.113549.1.1.5', standard: 'RFC 8017 (legacy verification only)', family: 'classical', pqc: false, verifyOnly: true },
  { id: 'rsa-sha384', oid: '1.2.840.113549.1.1.12', standard: 'RFC 8017 (verification only)', family: 'classical', pqc: false, verifyOnly: true },
  { id: 'rsa-sha512', oid: '1.2.840.113549.1.1.13', standard: 'RFC 8017 (verification only)', family: 'classical', pqc: false, verifyOnly: true },
  { id: 'ecdsa-p256-sha256', oid: '1.2.840.10045.4.3.2', standard: 'RFC 5758', family: 'classical', pqc: false },
  { id: 'ecdsa-p384-sha384', oid: '1.2.840.10045.4.3.3', standard: 'RFC 5758 (verification only)', family: 'classical', pqc: false, verifyOnly: true },
  { id: 'ecdsa-p521-sha512', oid: '1.2.840.10045.4.3.4', standard: 'RFC 5758 (verification only)', family: 'classical', pqc: false, verifyOnly: true },
  { id: 'ed25519', oid: '1.3.101.112', standard: 'RFC 8410', family: 'classical', pqc: false },
  mlDsa('ml-dsa-44', 17, 1312, 2420), mlDsa('ml-dsa-65', 18, 1952, 3309), mlDsa('ml-dsa-87', 19, 2592, 4627),
  slhDsa('sha2', '128', 's', 20), slhDsa('sha2', '128', 'f', 21),
  slhDsa('sha2', '192', 's', 22), slhDsa('sha2', '192', 'f', 23),
  slhDsa('sha2', '256', 's', 24), slhDsa('sha2', '256', 'f', 25),
  slhDsa('shake', '128', 's', 26), slhDsa('shake', '128', 'f', 27),
  slhDsa('shake', '192', 's', 28), slhDsa('shake', '192', 'f', 29),
  slhDsa('shake', '256', 's', 30), slhDsa('shake', '256', 'f', 31),
] satisfies AlgorithmProfile[])

export function algorithmForId(id: string): AlgorithmProfile {
  const profile = ALGORITHMS.find((item) => item.id === id)
  if (!profile) throw new Error(`ALGORITHM_NOT_ALLOWED: ${id}`)
  return profile
}

export function algorithmForOid(oid: string): AlgorithmProfile | undefined {
  return ALGORITHMS.find((item) => item.oid === oid)
}

export function keyAlgorithm(keyType: string): AlgorithmProfile {
  const mapped: Record<string, string> = {
    rsa: 'rsa-sha256', 'rsa-pss': 'rsa-sha256', ec: 'ecdsa-p256-sha256', ed25519: 'ed25519',
  }
  const id = mapped[keyType] ?? keyType
  return algorithmForId(id)
}
