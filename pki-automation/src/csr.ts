import type { KeyObject } from 'node:crypto'
import { algorithmForId, keyAlgorithm, type SignatureAlgorithm } from './algorithms.js'
import { bitString, children, decodeOid, exactNode, integer, octetString, oid, sequence, set, der } from './der.js'
import { OpenSslProvider, type SigningKey } from './provider.js'
import { algorithmIdentifier, encodeGeneralNames, encodeName, EXT, type CertificateSubject } from './x509.js'

export function createCsr(key: SigningKey, subject: CertificateSubject, options: { allowExperimentalPqc?: boolean } = {}, provider = new OpenSslProvider()): Buffer {
  const profile = algorithmForId(key.algorithm)
  if (profile.pqc && !options.allowExperimentalPqc) throw new Error('PQC_ACME_REQUIRES_EXPLICIT_EXPERIMENTAL_OPT_IN')
  const san = encodeGeneralNames(subject)
  if (!san) throw new Error('CSR_SAN_REQUIRED')
  const extensionRequest = sequence(sequence(oid(EXT.subjectAltName), octetString(san)))
  const attributes = der(0xa0, sequence(oid('1.2.840.113549.1.9.14'), set(extensionRequest)))
  const requestInfo = sequence(
    integer(0), encodeName(subject), Buffer.from(key.publicKey.export({ format: 'der', type: 'spki' })), attributes,
  )
  const signature = provider.sign(key.algorithm, key.privateKey, requestInfo)
  return sequence(requestInfo, algorithmIdentifier(profile), bitString(signature))
}

export function parseCsr(csr: Buffer): { requestInfo: Buffer; signatureAlgorithm: string; subjectPublicKeyInfo: Buffer } {
  const root = exactNode(csr, 0x30)
  const [requestInfo, algorithm, signature, ...rest] = children(root)
  if (!requestInfo || !algorithm || !signature || rest.length) throw new Error('CSR_INVALID')
  const info = children(requestInfo, 0x30)
  if (info.length < 4 || info[0].tag !== 0x02 || info[3].tag !== 0xa0) throw new Error('CSR_REQUEST_INFO_INVALID')
  const algorithmOid = children(algorithm, 0x30)[0]
  return { requestInfo: requestInfo.raw, signatureAlgorithm: algorithmOid ? decodeOid(algorithmOid.content) : '', subjectPublicKeyInfo: info[2].raw }
}
