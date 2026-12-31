import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse, type Server } from 'node:http'
import {
  children, decodeBitString, decodeInteger, decodeOid, decodeTime, der, enumerated, exactNode, generalizedTime,
  integer, octetString, oid, sequence,
} from './der.js'
import { algorithmForId, algorithmForOid } from './algorithms.js'
import { OpenSslProvider, type SigningKey } from './provider.js'
import {
  algorithmIdentifier, authorityInfo, certificatePem, EKU, extendedKeyUsage, EXT, parseCertificate,
  serialDer, verifyCertificateSignature, type ParsedCertificate,
} from './x509.js'

const SHA1_ALGORITHM = sequence(oid('1.3.14.3.2.26'), der(0x05))
const OCSP_BASIC = '1.3.6.1.5.5.7.48.1.1'
const OCSP_NONCE = '1.3.6.1.5.5.7.48.1.2'
const MAX_OCSP_REQUEST = 16 * 1024
const MAX_OCSP_RESPONSE = 256 * 1024

export interface CertId { der: Buffer; issuerNameHash: Buffer; issuerKeyHash: Buffer; serial: bigint }

export function createCertId(certificate: ParsedCertificate, issuer: ParsedCertificate): CertId {
  const issuerNameHash = createHash('sha1').update(certificate.issuerDer).digest()
  const issuerKeyHash = createHash('sha1').update(issuer.subjectPublicKey).digest()
  const derBytes = sequence(SHA1_ALGORITHM, octetString(issuerNameHash), octetString(issuerKeyHash), serialDer(certificate.serial))
  return { der: derBytes, issuerNameHash, issuerKeyHash, serial: certificate.serial }
}

function parseCertId(node: ReturnType<typeof exactNode>): CertId {
  const [hashAlgorithm, nameHash, keyHash, serial, ...rest] = children(node, 0x30)
  if (!hashAlgorithm || !nameHash || !keyHash || !serial || rest.length || nameHash.tag !== 0x04 || keyHash.tag !== 0x04) throw new Error('OCSP_CERT_ID_INVALID')
  if (!hashAlgorithm.raw.equals(SHA1_ALGORITHM)) throw new Error('OCSP_CERT_ID_HASH_UNSUPPORTED')
  const value = decodeInteger(serial)
  return { der: node.raw, issuerNameHash: nameHash.content, issuerKeyHash: keyHash.content, serial: value }
}

function extension(identifier: string, value: Buffer): Buffer {
  return sequence(oid(identifier), octetString(value))
}

export function createOcspRequest(certificate: ParsedCertificate, issuer: ParsedCertificate, nonce: Buffer = randomBytes(32)): { der: Buffer; certId: CertId; nonce: Buffer } {
  if (nonce.length < 16 || nonce.length > 64) throw new Error('OCSP_NONCE_LENGTH_INVALID')
  const certId = createCertId(certificate, issuer)
  const request = sequence(certId.der)
  const tbs = sequence(sequence(request), der(0xa2, sequence(extension(OCSP_NONCE, octetString(nonce)))))
  return { der: sequence(tbs), certId, nonce }
}

export function parseOcspRequest(input: Buffer): { certId: CertId; nonce?: Buffer } {
  if (input.length > MAX_OCSP_REQUEST) throw new Error('OCSP_REQUEST_TOO_LARGE')
  const root = exactNode(input, 0x30)
  const [tbs, optionalSignature, ...rest] = children(root)
  if (!tbs || optionalSignature || rest.length) throw new Error('OCSP_SIGNED_REQUEST_UNSUPPORTED')
  const tbsItems = children(tbs, 0x30)
  const requestList = tbsItems.find((item) => item.tag === 0x30)
  if (!requestList) throw new Error('OCSP_REQUEST_LIST_MISSING')
  const requests = children(requestList)
  if (requests.length !== 1) throw new Error('OCSP_EXACTLY_ONE_REQUEST_REQUIRED')
  const [certIdNode, ...requestRest] = children(requests[0], 0x30)
  if (!certIdNode) throw new Error('OCSP_CERT_ID_MISSING')
  if (requestRest.length) throw new Error('OCSP_SINGLE_REQUEST_EXTENSIONS_UNSUPPORTED')
  if (tbsItems.some((item) => ![0x30, 0xa2].includes(item.tag))) throw new Error('OCSP_REQUEST_FIELD_UNSUPPORTED')
  let nonce: Buffer | undefined
  const extensions = tbsItems.find((item) => item.tag === 0xa2)
  if (extensions) {
    for (const entry of children(exactNode(extensions.content, 0x30))) {
      const [identifier, value, ...extra] = children(entry, 0x30)
      if (!identifier || !value || extra.length || identifier.tag !== 0x06 || value.tag !== 0x04) throw new Error('OCSP_EXTENSION_INVALID')
      if (decodeOid(identifier.content) === OCSP_NONCE) {
        if (nonce) throw new Error('OCSP_DUPLICATE_NONCE')
        nonce = exactNode(value.content, 0x04).content
        if (nonce.length < 16 || nonce.length > 64) throw new Error('OCSP_NONCE_LENGTH_INVALID')
      }
    }
  }
  return { certId: parseCertId(certIdNode), nonce }
}

export type OcspCertificateStatus = { status: 'good' } | { status: 'unknown' } | { status: 'revoked'; revocationTime: Date; reason?: number }

function statusDer(status: OcspCertificateStatus): Buffer {
  if (status.status === 'good') return der(0x80)
  if (status.status === 'unknown') return der(0x82)
  return der(0xa1, generalizedTime(status.revocationTime), status.reason === undefined ? Buffer.alloc(0) : der(0xa0, enumerated(status.reason)))
}

export interface OcspResponderOptions {
  issuer: ParsedCertificate
  responderCertificate?: ParsedCertificate
  responderKey: SigningKey
  status: OcspCertificateStatus
  certId: CertId
  nonce?: Buffer
  now?: Date
  thisUpdate?: Date
  nextUpdate?: Date
}

export function createOcspResponse(options: OcspResponderOptions, provider = new OpenSslProvider()): Buffer {
  const now = options.now ?? new Date()
  const thisUpdate = options.thisUpdate ?? now
  const nextUpdate = options.nextUpdate ?? new Date(now.getTime() + 10 * 60_000)
  if (nextUpdate <= thisUpdate) throw new Error('OCSP_VALIDITY_INTERVAL_INVALID')
  if (options.responderCertificate) {
    if (!extendedKeyUsage(options.responderCertificate).has(EKU.ocspSigning)) throw new Error('OCSP_RESPONDER_NOT_AUTHORIZED')
    if (!verifyCertificateSignature(options.responderCertificate, options.issuer, provider)) throw new Error('OCSP_RESPONDER_CERTIFICATE_INVALID')
  } else if (options.responderKey.algorithm !== options.issuer.publicKeyAlgorithm.id
    || !Buffer.from(options.responderKey.publicKey.export({ format: 'der', type: 'spki' })).equals(options.issuer.spkiDer)) throw new Error('OCSP_DIRECT_RESPONDER_KEY_MISMATCH')
  const signer = options.responderCertificate ?? options.issuer
  const responderKeyHash = createHash('sha1').update(signer.subjectPublicKey).digest()
  const single = sequence(options.certId.der, statusDer(options.status), generalizedTime(thisUpdate), der(0x80, generalizedTime(nextUpdate)))
  const responseData = sequence(
    der(0xa2, responderKeyHash), generalizedTime(now), sequence(single),
    options.nonce ? der(0xa1, sequence(extension(OCSP_NONCE, octetString(options.nonce)))) : Buffer.alloc(0),
  )
  const algorithm = algorithmIdentifier(algorithmForId(options.responderKey.algorithm))
  const signature = provider.sign(options.responderKey.algorithm, options.responderKey.privateKey, responseData)
  const basic = sequence(
    responseData, algorithm, der(0x03, Buffer.from([0]), signature),
    options.responderCertificate ? der(0xa0, sequence(options.responderCertificate.der)) : Buffer.alloc(0),
  )
  return sequence(enumerated(0), der(0xa0, sequence(oid(OCSP_BASIC), octetString(basic))))
}

export function createOcspError(status: 1 | 2 | 3 | 5 | 6): Buffer {
  return sequence(enumerated(status))
}

export interface VerifiedOcspResponse {
  status: OcspCertificateStatus
  producedAt: Date
  thisUpdate: Date
  nextUpdate: Date
  responder: 'issuer' | 'delegated'
}

function equal(left: Buffer, right: Buffer): boolean { return left.length === right.length && timingSafeEqual(left, right) }

export function verifyOcspResponse(
  responseBytes: Buffer,
  certificate: ParsedCertificate,
  issuer: ParsedCertificate,
  options: { nonce?: Buffer; now?: Date; maxAgeMs?: number; clockSkewMs?: number; allowPqc?: boolean } = {},
): VerifiedOcspResponse {
  if (responseBytes.length > MAX_OCSP_RESPONSE) throw new Error('OCSP_RESPONSE_TOO_LARGE')
  const now = options.now ?? new Date()
  const skew = options.clockSkewMs ?? 60_000
  const maxAge = options.maxAgeMs ?? 24 * 60 * 60_000
  const expected = createCertId(certificate, issuer)
  const root = exactNode(responseBytes, 0x30)
  const [status, responseBytesNode, ...rest] = children(root)
  if (!status || status.tag !== 0x0a || rest.length || decodeInteger({ ...status, tag: 0x02 }) !== 0n) throw new Error('OCSP_RESPONSE_NOT_SUCCESSFUL')
  if (!responseBytesNode || responseBytesNode.tag !== 0xa0) throw new Error('OCSP_RESPONSE_BYTES_MISSING')
  const responseType = exactNode(responseBytesNode.content, 0x30)
  const [typeNode, basicNode, ...typeRest] = children(responseType)
  if (!typeNode || !basicNode || typeRest.length || decodeOid(typeNode.content) !== OCSP_BASIC || basicNode.tag !== 0x04) throw new Error('OCSP_RESPONSE_TYPE_UNSUPPORTED')
  const basic = exactNode(basicNode.content, 0x30)
  const [responseData, signatureAlgorithm, signatureNode, certsNode, ...basicRest] = children(basic)
  if (!responseData || !signatureAlgorithm || !signatureNode || basicRest.length) throw new Error('OCSP_BASIC_RESPONSE_INVALID')
  const algorithmParts = children(signatureAlgorithm, 0x30)
  const signatureOid = algorithmParts[0] ? decodeOid(algorithmParts[0].content) : ''
  const signatureProfile = algorithmForOid(signatureOid)
  if (!signatureProfile) throw new Error('OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED')
  if (signatureProfile.id === 'rsa-sha1') throw new Error('OCSP_SIGNATURE_ALGORITHM_WEAK')
  if (!signatureAlgorithm.raw.equals(algorithmIdentifier(signatureProfile))) throw new Error('OCSP_SIGNATURE_ALGORITHM_PARAMETERS_INVALID')
  if (signatureProfile.pqc && !options.allowPqc) throw new Error('OCSP_PQC_NOT_ENABLED')
  const dataItems = children(responseData, 0x30)
  const responderId = dataItems.find((item) => item.tag === 0xa2)
  const producedAtNode = dataItems.find((item) => item.tag === 0x18)
  const responses = dataItems.find((item) => item.tag === 0x30)
  if (!responderId || !producedAtNode || !responses) throw new Error('OCSP_RESPONSE_DATA_INVALID')
  const producedAt = decodeTime(producedAtNode)
  if (Math.abs(now.getTime() - producedAt.getTime()) > maxAge + skew) throw new Error('OCSP_PRODUCED_AT_OUTSIDE_ACCEPTANCE_WINDOW')
  const singles = children(responses)
  if (singles.length !== 1) throw new Error('OCSP_SINGLE_RESPONSE_REQUIRED')
  const singleItems = children(singles[0], 0x30)
  const [certIdNode, certStatus, thisUpdateNode, nextUpdateNode, ...singleRest] = singleItems
  if (!certIdNode || !certStatus || !thisUpdateNode || !nextUpdateNode) throw new Error('OCSP_SINGLE_RESPONSE_INVALID')
  if (!equal(parseCertId(certIdNode).der, expected.der)) throw new Error('OCSP_CERT_ID_MISMATCH')
  const thisUpdate = decodeTime(thisUpdateNode)
  if (nextUpdateNode.tag !== 0x80) throw new Error('OCSP_NEXT_UPDATE_REQUIRED')
  const nextUpdate = decodeTime(exactNode(nextUpdateNode.content, 0x18))
  if (thisUpdate.getTime() > now.getTime() + skew || now.getTime() - thisUpdate.getTime() > maxAge + skew) throw new Error('OCSP_THIS_UPDATE_STALE_OR_FUTURE')
  if (nextUpdate <= thisUpdate || nextUpdate.getTime() < now.getTime() - skew) throw new Error('OCSP_NEXT_UPDATE_EXPIRED')
  let certificateStatus: OcspCertificateStatus
  if (certStatus.tag === 0x80 && !certStatus.content.length) certificateStatus = { status: 'good' }
  else if (certStatus.tag === 0x82 && !certStatus.content.length) certificateStatus = { status: 'unknown' }
  else if (certStatus.tag === 0xa1) {
    const [revocationTime, reason] = children(certStatus)
    if (!revocationTime || (reason && reason.tag !== 0xa0)) throw new Error('OCSP_REVOKED_INFO_INVALID')
    certificateStatus = { status: 'revoked', revocationTime: decodeTime(revocationTime), reason: reason ? Number(decodeInteger({ ...exactNode(reason.content, 0x0a), tag: 0x02 })) : undefined }
  } else throw new Error('OCSP_CERT_STATUS_INVALID')
  let responseNonce: Buffer | undefined
  const extensions = dataItems.find((item) => item.tag === 0xa1)
  if (extensions) {
    for (const entry of children(exactNode(extensions.content, 0x30))) {
      const [identifier, value] = children(entry, 0x30)
      if (identifier && value && decodeOid(identifier.content) === OCSP_NONCE) responseNonce = exactNode(value.content, 0x04).content
    }
  }
  if (options.nonce && (!responseNonce || !equal(responseNonce, options.nonce))) throw new Error('OCSP_NONCE_MISMATCH')
  const signerCandidates: Array<{ certificate: ParsedCertificate; delegated: boolean }> = [{ certificate: issuer, delegated: false }]
  if (certsNode) {
    if (certsNode.tag !== 0xa0) throw new Error('OCSP_RESPONDER_CERTS_INVALID')
    for (const certNode of children(exactNode(certsNode.content, 0x30))) signerCandidates.push({ certificate: parseCertificate(certNode.raw), delegated: true })
  }
  const signer = signerCandidates.find((candidate) => equal(createHash('sha1').update(candidate.certificate.subjectPublicKey).digest(), responderId.content))
  if (!signer) throw new Error('OCSP_RESPONDER_IDENTITY_MISMATCH')
  if (signer.certificate.publicKeyAlgorithm.id !== signatureProfile.id) throw new Error('OCSP_SIGNER_ALGORITHM_MISMATCH')
  if (signer.delegated) {
    if (now < signer.certificate.notBefore || now > signer.certificate.notAfter) throw new Error('OCSP_RESPONDER_CERTIFICATE_EXPIRED')
    if (!extendedKeyUsage(signer.certificate).has(EKU.ocspSigning)) throw new Error('OCSP_RESPONDER_NOT_AUTHORIZED')
    if (!signer.certificate.issuerDer.equals(issuer.subjectDer) || !verifyCertificateSignature(signer.certificate, issuer)) throw new Error('OCSP_RESPONDER_ISSUER_MISMATCH')
    if (!signer.certificate.extensions.has(EXT.ocspNoCheck)) throw new Error('OCSP_RESPONDER_REVOCATION_UNRESOLVED')
  }
  const provider = new OpenSslProvider()
  const signerKey = provider.publicFromSpki(signer.certificate.publicKeyAlgorithm.id, signer.certificate.spkiDer)
  if (!provider.verify(signatureProfile.id, signerKey, responseData.raw, decodeBitString(signatureNode))) throw new Error('OCSP_SIGNATURE_INVALID')
  return { status: certificateStatus, producedAt, thisUpdate, nextUpdate, responder: signer.delegated ? 'delegated' : 'issuer' }
}

export class RevocationStore {
  private readonly issued = new Map<string, ParsedCertificate>()
  private readonly revoked = new Map<string, { revocationTime: Date; reason?: number }>()
  constructor(readonly issuer: ParsedCertificate, certificates: ParsedCertificate[] = []) {
    for (const certificate of certificates) this.issued.set(certificate.serialHex, certificate)
  }
  issue(certificate: ParsedCertificate): void { this.issued.set(certificate.serialHex, certificate) }
  revoke(serial: bigint | string, revocationTime = new Date(), reason = 0): void {
    const hex = typeof serial === 'string' ? serial : serial.toString(16)
    if (!this.issued.has(hex)) throw new Error('CANNOT_REVOKE_UNKNOWN_CERTIFICATE')
    this.revoked.set(hex, { revocationTime, reason })
  }
  status(certId: CertId): OcspCertificateStatus {
    if (!equal(certId.issuerNameHash, createHash('sha1').update(this.issuer.subjectDer).digest())
      || !equal(certId.issuerKeyHash, createHash('sha1').update(this.issuer.subjectPublicKey).digest())) return { status: 'unknown' }
    const certificate = this.issued.get(certId.serial.toString(16))
    if (!certificate) return { status: 'unknown' }
    const revoked = this.revoked.get(certId.serial.toString(16))
    return revoked ? { status: 'revoked', ...revoked } : { status: 'good' }
  }
}

export function createOcspServer(store: RevocationStore, responderKey: SigningKey, responderCertificate?: ParsedCertificate): Server {
  return createServer((request, response) => { void handleOcspHttp(request, response, store, responderKey, responderCertificate) })
}

async function handleOcspHttp(request: IncomingMessage, response: ServerResponse, store: RevocationStore, responderKey: SigningKey, responderCertificate?: ParsedCertificate): Promise<void> {
  const send = (status: number, body: Buffer) => {
    response.writeHead(status, { 'content-type': 'application/ocsp-response', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' })
    response.end(body)
  }
  try {
    let body: Buffer
    if (request.method === 'POST') {
      if (request.headers['content-type'] !== 'application/ocsp-request') throw new Error('OCSP_CONTENT_TYPE_INVALID')
      const chunks: Buffer[] = []
      let size = 0
      for await (const chunk of request) {
        size += Buffer.from(chunk).length
        if (size > MAX_OCSP_REQUEST) throw new Error('OCSP_REQUEST_TOO_LARGE')
        chunks.push(Buffer.from(chunk))
      }
      body = Buffer.concat(chunks)
    } else if (request.method === 'GET') {
      const encoded = new URL(request.url ?? '/', 'http://localhost').pathname.slice(1)
      if (!encoded || encoded.length > MAX_OCSP_REQUEST * 2) throw new Error('OCSP_GET_REQUEST_INVALID')
      body = Buffer.from(decodeURIComponent(encoded), 'base64url')
    } else {
      response.writeHead(405, { allow: 'GET, POST' }).end()
      return
    }
    const parsed = parseOcspRequest(body)
    const ocsp = createOcspResponse({
      issuer: store.issuer, responderKey, responderCertificate, certId: parsed.certId,
      status: store.status(parsed.certId), nonce: parsed.nonce,
    })
    send(200, ocsp)
  } catch {
    send(200, createOcspError(1))
  }
}

export class OcspCache {
  private readonly entries = new Map<string, { body: Buffer; expires: Date }>()
  constructor(private readonly maximumEntries = 1024) {}
  private key(url: string, request: Buffer): string { return createHash('sha256').update(url).update(request).digest('hex') }
  get(url: string, request: Buffer, now = new Date()): Buffer | undefined {
    const key = this.key(url, request)
    const entry = this.entries.get(key)
    if (!entry) return undefined
    if (entry.expires <= now) { this.entries.delete(key); return undefined }
    return entry.body
  }
  set(url: string, request: Buffer, body: Buffer, verified: VerifiedOcspResponse): void {
    if (this.entries.size >= this.maximumEntries) this.entries.delete(this.entries.keys().next().value!)
    this.entries.set(this.key(url, request), { body, expires: verified.nextUpdate })
  }
}

export async function fetchAndVerifyOcsp(
  url: string, request: ReturnType<typeof createOcspRequest>, certificate: ParsedCertificate, issuer: ParsedCertificate,
  options: { cache?: OcspCache; timeoutMs?: number; allowPqc?: boolean } = {},
): Promise<VerifiedOcspResponse> {
  const cached = options.cache?.get(url, request.der)
  const body = cached ?? await (async () => {
    if (new URL(url).protocol !== 'http:') throw new Error('OCSP_HTTP_URL_REQUIRED')
    const response = await fetch(url, {
      method: 'POST', headers: { 'content-type': 'application/ocsp-request', accept: 'application/ocsp-response' },
      body: request.der, signal: AbortSignal.timeout(options.timeoutMs ?? 5000), redirect: 'error',
    })
    if (!response.ok || response.headers.get('content-type')?.split(';')[0] !== 'application/ocsp-response') throw new Error('OCSP_HTTP_RESPONSE_INVALID')
    const bytes = Buffer.from(await response.arrayBuffer())
    if (bytes.length > MAX_OCSP_RESPONSE) throw new Error('OCSP_RESPONSE_TOO_LARGE')
    return bytes
  })()
  const verified = verifyOcspResponse(body, certificate, issuer, { nonce: request.nonce, allowPqc: options.allowPqc })
  if (!cached) options.cache?.set(url, request.der, body, verified)
  return verified
}
