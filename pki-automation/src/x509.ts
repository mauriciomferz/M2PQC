import { createHash, randomBytes, type KeyObject } from 'node:crypto'
import { isIP } from 'node:net'
import {
  bitString, boolean, certificateTime, children, decodeBitString, decodeInteger, decodeOid, decodeTime,
  der, exactNode, expectTag, fromPem, generalizedTime, ia5String, integer, integerContent, octetString,
  oid, pem, printableString, readNode, sequence, set, utf8String, type DerNode,
} from './der.js'
import { algorithmForId, algorithmForOid, keyAlgorithm, type AlgorithmProfile, type SignatureAlgorithm } from './algorithms.js'
import { OpenSslProvider, type SigningKey } from './provider.js'

export const EXT = {
  subjectKeyIdentifier: '2.5.29.14', keyUsage: '2.5.29.15', subjectAltName: '2.5.29.17',
  basicConstraints: '2.5.29.19', cRLDistributionPoints: '2.5.29.31', authorityKeyIdentifier: '2.5.29.35',
  extendedKeyUsage: '2.5.29.37', authorityInfoAccess: '1.3.6.1.5.5.7.1.1', ocspNoCheck: '1.3.6.1.5.5.7.48.1.5',
} as const

export const EKU = {
  serverAuth: '1.3.6.1.5.5.7.3.1', clientAuth: '1.3.6.1.5.5.7.3.2', ocspSigning: '1.3.6.1.5.5.7.3.9',
} as const

export interface CertificateSubject {
  commonName?: string
  organization?: string
  country?: string
  dnsNames?: string[]
  ipAddresses?: string[]
  uris?: string[]
  emailAddresses?: string[]
}

export interface CertificateExtension {
  oid: string
  critical: boolean
  value: Buffer
  raw: Buffer
}

export interface ParsedNameAttribute { oid: string; value: string }

export interface ParsedCertificate {
  der: Buffer
  tbsDer: Buffer
  serial: bigint
  serialHex: string
  signatureAlgorithm: AlgorithmProfile
  publicKeyAlgorithm: AlgorithmProfile
  issuerDer: Buffer
  subjectDer: Buffer
  issuer: ParsedNameAttribute[]
  subject: ParsedNameAttribute[]
  notBefore: Date
  notAfter: Date
  spkiDer: Buffer
  subjectPublicKey: Buffer
  signature: Buffer
  extensions: Map<string, CertificateExtension>
  version: number
}

export interface IssueCertificateOptions {
  subject: CertificateSubject
  publicKey: KeyObject
  issuerKey: SigningKey
  issuerCertificate?: ParsedCertificate
  serial?: bigint
  notBefore: Date
  notAfter: Date
  isCa?: boolean
  pathLength?: number
  ocspUrl?: string
  caIssuersUrl?: string
  crlUrl?: string
  ocspNoCheck?: boolean
  usages?: Array<keyof typeof EKU>
}

export interface ChainVerificationOptions {
  now?: Date
  requireAki?: boolean
  independentVerifier?: (certificate: ParsedCertificate, issuer: ParsedCertificate) => boolean
}

function validateText(value: string, field: string, maximum = 256): void {
  if (!value || value.length > maximum || /[\u0000-\u001f\u007f]/.test(value)) throw new Error(`${field}_INVALID`)
}

export function encodeName(subject: CertificateSubject): Buffer {
  const attributes: Buffer[] = []
  if (subject.country) {
    validateText(subject.country, 'COUNTRY', 2)
    if (!/^[A-Z]{2}$/.test(subject.country)) throw new Error('COUNTRY_INVALID')
    attributes.push(set(sequence(oid('2.5.4.6'), printableString(subject.country))))
  }
  if (subject.organization) {
    validateText(subject.organization, 'ORGANIZATION')
    attributes.push(set(sequence(oid('2.5.4.10'), utf8String(subject.organization))))
  }
  if (subject.commonName) {
    validateText(subject.commonName, 'COMMON_NAME')
    attributes.push(set(sequence(oid('2.5.4.3'), utf8String(subject.commonName))))
  }
  return sequence(...attributes)
}

function parseName(node: DerNode): ParsedNameAttribute[] {
  if (node.tag !== 0x30) throw new Error('NAME_INVALID')
  return children(node).flatMap((rdn) => children(rdn, 0x31).map((attribute) => {
    const [identifier, value, ...rest] = children(attribute, 0x30)
    if (!identifier || !value || rest.length || identifier.tag !== 0x06) throw new Error('NAME_ATTRIBUTE_INVALID')
    if (![0x0c, 0x13, 0x16, 0x14, 0x1e].includes(value.tag)) throw new Error('NAME_STRING_UNSUPPORTED')
    return { oid: decodeOid(identifier.content), value: value.content.toString(value.tag === 0x1e ? 'utf16le' : 'utf8') }
  }))
}

function encodeIpAddress(value: string): Buffer {
  const version = isIP(value)
  if (version === 4) return Buffer.from(value.split('.').map(Number))
  if (version !== 6 || value.includes('.')) throw new Error('IP_ADDRESS_ENCODING_INVALID')
  const halves = value.split('::')
  if (halves.length > 2) throw new Error('IP_ADDRESS_ENCODING_INVALID')
  const head = halves[0] ? halves[0].split(':') : []
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : []
  if (halves.length === 1 && head.length !== 8) throw new Error('IP_ADDRESS_ENCODING_INVALID')
  if (halves.length === 2 && head.length + tail.length > 7) throw new Error('IP_ADDRESS_ENCODING_INVALID')
  const groups = [...head, ...Array<string>(8 - head.length - tail.length).fill('0'), ...tail]
  if (groups.length !== 8 || groups.some((part) => !/^[0-9A-Fa-f]{1,4}$/.test(part))) throw new Error('IP_ADDRESS_ENCODING_INVALID')
  const bytes = Buffer.alloc(16)
  groups.forEach((part, index) => bytes.writeUInt16BE(Number.parseInt(part, 16), index * 2))
  return bytes
}

export function encodeGeneralNames(subject: CertificateSubject): Buffer | undefined {
  const names: Buffer[] = []
  for (const value of subject.emailAddresses ?? []) {
    validateText(value, 'EMAIL')
    if (!/^[^\s@]+@[^\s@]+$/.test(value)) throw new Error('EMAIL_INVALID')
    names.push(der(0x81, Buffer.from(value, 'ascii')))
  }
  for (const value of subject.dnsNames ?? []) {
    validateText(value, 'DNS_NAME', 253)
    if (!/^(\*\.)?[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(value) || value.includes('..')) throw new Error('DNS_NAME_INVALID')
    names.push(der(0x82, Buffer.from(value.toLowerCase(), 'ascii')))
  }
  for (const value of subject.uris ?? []) {
    validateText(value, 'URI', 2048)
    const url = new URL(value)
    if (!['https:', 'http:', 'spiffe:'].includes(url.protocol)) throw new Error('URI_SCHEME_NOT_ALLOWED')
    names.push(der(0x86, Buffer.from(value, 'ascii')))
  }
  for (const value of subject.ipAddresses ?? []) {
    if (!isIP(value)) throw new Error('IP_ADDRESS_INVALID')
    names.push(der(0x87, encodeIpAddress(value)))
  }
  return names.length ? sequence(...names) : undefined
}

function keyIdentifier(publicKey: KeyObject, spki: Buffer, publicKeyAlgorithm: AlgorithmProfile): Buffer {
  const key = parseSpki(spki)
  return createHash(publicKeyAlgorithm.pqc ? 'sha256' : 'sha1').update(publicKeyAlgorithm.pqc ? key.publicKey : spki).digest().subarray(0, 20)
}

function usageBits(indices: number[]): Buffer {
  if (!indices.length) throw new Error('KEY_USAGE_EMPTY')
  const highest = Math.max(...indices)
  const raw = Buffer.alloc(Math.floor(highest / 8) + 1)
  for (const index of indices) raw[Math.floor(index / 8)] |= 1 << (7 - index % 8)
  return bitString(raw, raw.length * 8 - highest - 1)
}

function extension(identifier: string, value: Buffer, critical = false): Buffer {
  return sequence(oid(identifier), critical ? boolean(true) : Buffer.alloc(0), octetString(value))
}

function authorityInfoAccess(ocspUrl?: string, caIssuersUrl?: string): Buffer | undefined {
  const descriptions: Buffer[] = []
  for (const [identifier, value] of [['1.3.6.1.5.5.7.48.1', ocspUrl], ['1.3.6.1.5.5.7.48.2', caIssuersUrl]] as const) {
    if (!value) continue
    const url = new URL(value)
    if (url.protocol !== 'http:') throw new Error('AIA_URL_MUST_USE_HTTP')
    descriptions.push(sequence(oid(identifier), der(0x86, Buffer.from(value, 'ascii'))))
  }
  return descriptions.length ? sequence(...descriptions) : undefined
}

function crlDistributionPoints(url?: string): Buffer | undefined {
  if (!url) return undefined
  if (new URL(url).protocol !== 'http:') throw new Error('CRL_URL_MUST_USE_HTTP')
  const name = der(0xa0, der(0x86, Buffer.from(url, 'ascii')))
  return sequence(sequence(der(0xa0, name)))
}

export function algorithmIdentifier(profile: AlgorithmProfile): Buffer {
  return sequence(oid(profile.oid), profile.id.startsWith('rsa-') ? der(0x05) : Buffer.alloc(0))
}

function parseAlgorithm(node: DerNode): { profile: AlgorithmProfile; parameters: DerNode[] } {
  const [identifier, ...parameters] = children(node, 0x30)
  if (!identifier || identifier.tag !== 0x06 || parameters.length > 1) throw new Error('ALGORITHM_IDENTIFIER_INVALID')
  const profile = algorithmForOid(decodeOid(identifier.content))
  if (!profile) throw new Error(`ALGORITHM_UNSUPPORTED: ${decodeOid(identifier.content)}`)
  if (profile.pqc && parameters.length) throw new Error('PQC_ALGORITHM_PARAMETERS_MUST_BE_ABSENT')
  if (profile.id.startsWith('rsa-') && parameters.length && (parameters[0].tag !== 0x05 || parameters[0].content.length)) throw new Error('RSA_PARAMETERS_INVALID')
  if ((profile.id.startsWith('ecdsa-') || profile.id === 'ed25519') && parameters.length) throw new Error('SIGNATURE_PARAMETERS_MUST_BE_ABSENT')
  return { profile, parameters }
}

function parseSpkiAlgorithm(node: DerNode): AlgorithmProfile {
  const [identifier, ...parameters] = children(node, 0x30)
  if (!identifier || identifier.tag !== 0x06) throw new Error('SPKI_ALGORITHM_INVALID')
  const identifierText = decodeOid(identifier.content)
  if (identifierText === '1.2.840.113549.1.1.1') {
    if (parameters.length > 1 || (parameters.length === 1 && (parameters[0].tag !== 0x05 || parameters[0].content.length))) throw new Error('RSA_SPKI_PARAMETERS_INVALID')
    return algorithmForId('rsa-sha256')
  }
  if (identifierText === '1.2.840.10045.2.1') {
    if (parameters.length !== 1 || parameters[0].tag !== 0x06) throw new Error('EC_SPKI_CURVE_NOT_ALLOWED')
    const curve = decodeOid(parameters[0].content)
    if (curve === '1.2.840.10045.3.1.7') return algorithmForId('ecdsa-p256-sha256')
    if (curve === '1.3.132.0.34') return algorithmForId('ecdsa-p384-sha384')
    if (curve === '1.3.132.0.35') return algorithmForId('ecdsa-p521-sha512')
    throw new Error('EC_SPKI_CURVE_NOT_ALLOWED')
  }
  const profile = algorithmForOid(identifierText)
  if (!profile || profile.id === 'rsa-sha256' || profile.id === 'ecdsa-p256-sha256') throw new Error(`SPKI_ALGORITHM_UNSUPPORTED: ${identifierText}`)
  if (profile.pqc || profile.id === 'ed25519') {
    if (parameters.length) throw new Error('SPKI_PARAMETERS_MUST_BE_ABSENT')
    return profile
  }
  throw new Error('SPKI_ALGORITHM_INVALID')
}

function parseSpki(spki: Buffer): { profile: AlgorithmProfile; publicKey: Buffer } {
  const node = exactNode(spki, 0x30)
  const [algorithm, key, ...rest] = children(node)
  if (!algorithm || !key || rest.length) throw new Error('SPKI_INVALID')
  const parsed = parseSpkiAlgorithm(algorithm)
  const publicKey = decodeBitString(key)
  if (parsed.publicKeyBytes !== undefined && publicKey.length !== parsed.publicKeyBytes) throw new Error('PQC_PUBLIC_KEY_LENGTH_INVALID')
  return { profile: parsed, publicKey }
}

export function issueCertificate(options: IssueCertificateOptions, provider = new OpenSslProvider()): ParsedCertificate {
  const { subject, issuerKey } = options
  const isCa = options.isCa ?? false
  const publicKeyAlgorithm = keyAlgorithm(options.publicKey.asymmetricKeyType ?? '')
  if (options.issuerKey.algorithm === 'ecdsa-p256-sha256' && options.issuerKey.publicKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new Error('ECDSA_CURVE_NOT_ALLOWED')
  const spki = Buffer.from(options.publicKey.export({ format: 'der', type: 'spki' }))
  parseSpki(spki)
  if (!options.issuerCertificate && !spki.equals(Buffer.from(issuerKey.publicKey.export({ format: 'der', type: 'spki' })))) throw new Error('SELF_SIGNED_PUBLIC_KEY_MISMATCH')
  if (options.notAfter <= options.notBefore) throw new Error('CERTIFICATE_VALIDITY_INVALID')
  if (options.notAfter.getTime() - options.notBefore.getTime() > 825 * 86400_000 && !isCa) throw new Error('LEAF_VALIDITY_EXCEEDS_LOCAL_POLICY')
  const issuerName = options.issuerCertificate?.subjectDer ?? encodeName(subject)
  if (options.issuerCertificate) {
    if (!options.issuerCertificate.extensions.get(EXT.basicConstraints)) throw new Error('ISSUER_BASIC_CONSTRAINTS_MISSING')
    if (options.notBefore < options.issuerCertificate.notBefore || options.notAfter > options.issuerCertificate.notAfter) throw new Error('CERTIFICATE_VALIDITY_EXCEEDS_ISSUER')
  }
  const serial = options.serial ?? BigInt(`0x${randomBytes(20).toString('hex')}`) & ((1n << 159n) - 1n)
  if (serial <= 0n || serial >= (1n << 159n)) throw new Error('SERIAL_NUMBER_INVALID')
  const profile = algorithmForId(issuerKey.algorithm)
  if (profile.verifyOnly) throw new Error(`ALGORITHM_VERIFY_ONLY: ${profile.id}`)
  const algorithm = algorithmIdentifier(profile)
  const ski = keyIdentifier(options.publicKey, spki, publicKeyAlgorithm)
  const issuerSki = options.issuerCertificate
    ? (() => {
        const extension = options.issuerCertificate.extensions.get(EXT.subjectKeyIdentifier)
        return extension ? exactNode(extension.value, 0x04).content : keyIdentifier(issuerKey.publicKey, options.issuerCertificate.spkiDer, options.issuerCertificate.publicKeyAlgorithm)
      })()
    : ski
  const extensions: Buffer[] = [
    extension(EXT.basicConstraints, sequence(isCa ? boolean(true) : Buffer.alloc(0), isCa && options.pathLength !== undefined ? integer(options.pathLength) : Buffer.alloc(0)), true),
    extension(EXT.keyUsage, usageBits(isCa ? [0, 5, 6] : [0]), true),
    extension(EXT.subjectKeyIdentifier, octetString(ski)),
    extension(EXT.authorityKeyIdentifier, sequence(der(0x80, issuerSki))),
  ]
  const usages = options.usages ?? (isCa ? [] : ['serverAuth'])
  if (usages.length) extensions.push(extension(EXT.extendedKeyUsage, sequence(...usages.map((usage) => oid(EKU[usage])))))
  const san = encodeGeneralNames(subject)
  if (san) extensions.push(extension(EXT.subjectAltName, san, !subject.commonName && !subject.organization && !subject.country))
  const aia = authorityInfoAccess(options.ocspUrl, options.caIssuersUrl)
  if (aia) extensions.push(extension(EXT.authorityInfoAccess, aia))
  const crl = crlDistributionPoints(options.crlUrl)
  if (crl) extensions.push(extension(EXT.cRLDistributionPoints, crl))
  if (options.ocspNoCheck) {
    if (!usages.includes('ocspSigning')) throw new Error('OCSP_NOCHECK_REQUIRES_DELEGATED_RESPONDER')
    extensions.push(extension(EXT.ocspNoCheck, der(0x05)))
  }
  const tbs = sequence(
    der(0xa0, integer(2)), integer(serial), algorithm, issuerName,
    sequence(certificateTime(options.notBefore), certificateTime(options.notAfter)), encodeName(subject), spki,
    der(0xa3, sequence(...extensions)),
  )
  const signature = provider.sign(issuerKey.algorithm, issuerKey.privateKey, tbs)
  const certificate = parseCertificate(sequence(tbs, algorithm, bitString(signature)))
  if (!verifyCertificateSignature(certificate, options.issuerCertificate ?? certificate, provider)) throw new Error('ISSUED_CERTIFICATE_SIGNATURE_INVALID')
  return certificate
}

export function parseCertificate(input: Buffer | string): ParsedCertificate {
  const derBytes = typeof input === 'string' ? fromPem(input, 'CERTIFICATE') : input
  const root = exactNode(derBytes, 0x30)
  const [tbs, outerAlgorithm, signatureNode, ...outerRest] = children(root)
  if (!tbs || !outerAlgorithm || !signatureNode || outerRest.length) throw new Error('CERTIFICATE_STRUCTURE_INVALID')
  const signatureAlgorithm = parseAlgorithm(outerAlgorithm).profile
  const tbsChildren = children(tbs, 0x30)
  let index = 0
  let version = 1
  if (tbsChildren[index]?.tag === 0xa0) {
    const versionNode = exactNode(tbsChildren[index].content, 0x02)
    version = Number(decodeInteger(versionNode)) + 1
    index += 1
  }
  if (version !== 3) throw new Error('CERTIFICATE_VERSION_UNSUPPORTED')
  const serialNode = tbsChildren[index++]
  const innerAlgorithm = tbsChildren[index++]
  const issuer = tbsChildren[index++]
  const validity = tbsChildren[index++]
  const subject = tbsChildren[index++]
  const spki = tbsChildren[index++]
  if (![serialNode, innerAlgorithm, issuer, validity, subject, spki].every(Boolean)) throw new Error('TBS_CERTIFICATE_TRUNCATED')
  if (!innerAlgorithm.raw.equals(outerAlgorithm.raw)) throw new Error('CERTIFICATE_ALGORITHM_MISMATCH')
  const validityChildren = children(validity, 0x30)
  if (validityChildren.length !== 2) throw new Error('CERTIFICATE_VALIDITY_INVALID')
  const publicKey = parseSpki(spki.raw)
  const extensions = new Map<string, CertificateExtension>()
  let extensionNode: DerNode | undefined
  for (; index < tbsChildren.length; index += 1) {
    const item = tbsChildren[index]
    if (item.tag === 0xa3 && !extensionNode) extensionNode = item
    else if (![0x81, 0x82].includes(item.tag)) throw new Error('TBS_CERTIFICATE_FIELD_INVALID')
  }
  if (extensionNode) {
    const list = exactNode(extensionNode.content, 0x30)
    for (const entry of children(list)) {
      const [identifier, ...rest] = children(entry, 0x30)
      if (!identifier || identifier.tag !== 0x06) throw new Error('EXTENSION_INVALID')
      let critical = false
      let value: DerNode | undefined
      if (rest.length === 1) value = rest[0]
      else if (rest.length === 2 && rest[0].tag === 0x01) {
        if (rest[0].content.length !== 1 || ![0, 0xff].includes(rest[0].content[0])) throw new Error('EXTENSION_BOOLEAN_INVALID')
        critical = rest[0].content[0] === 0xff
        value = rest[1]
      }
      if (!value || value.tag !== 0x04) throw new Error('EXTENSION_VALUE_INVALID')
      const identifierText = decodeOid(identifier.content)
      if (extensions.has(identifierText)) throw new Error('DUPLICATE_EXTENSION')
      exactNode(value.content)
      extensions.set(identifierText, { oid: identifierText, critical, value: value.content, raw: entry.raw })
    }
  }
  const serial = decodeInteger(serialNode)
  if (serial <= 0n || serial >= (1n << 160n)) throw new Error('SERIAL_NUMBER_INVALID')
  return {
    der: derBytes, tbsDer: tbs.raw, serial, serialHex: serial.toString(16), signatureAlgorithm,
    publicKeyAlgorithm: publicKey.profile, issuerDer: issuer.raw, subjectDer: subject.raw,
    issuer: parseName(issuer), subject: parseName(subject),
    notBefore: decodeTime(validityChildren[0]), notAfter: decodeTime(validityChildren[1]),
    spkiDer: spki.raw, subjectPublicKey: publicKey.publicKey, signature: decodeBitString(signatureNode), extensions, version,
  }
}

export function verifyCertificateSignature(certificate: ParsedCertificate, issuer: ParsedCertificate, provider = new OpenSslProvider()): boolean {
  const compatibleRsa = certificate.signatureAlgorithm.id.startsWith('rsa-') && issuer.publicKeyAlgorithm.id.startsWith('rsa-')
  const compatibleEcdsa = certificate.signatureAlgorithm.id.startsWith('ecdsa-') && issuer.publicKeyAlgorithm.id.startsWith('ecdsa-')
  if (certificate.signatureAlgorithm.id !== issuer.publicKeyAlgorithm.id && !compatibleRsa && !compatibleEcdsa) return false
  if (certificate.signatureAlgorithm.publicKeyBytes !== undefined && certificate.signature.length !== certificate.signatureAlgorithm.signatureBytes) return false
  try {
    const publicKey = provider.publicFromSpki(issuer.publicKeyAlgorithm.id, issuer.spkiDer)
    return provider.verify(certificate.signatureAlgorithm.id, publicKey, certificate.tbsDer, certificate.signature)
  } catch {
    return false
  }
}

export function extensionSequence(certificate: ParsedCertificate, identifier: string): DerNode[] {
  const value = certificate.extensions.get(identifier)
  return value ? children(exactNode(value.value, 0x30)) : []
}

export function basicConstraints(certificate: ParsedCertificate): { ca: boolean; pathLength?: number } | undefined {
  const value = certificate.extensions.get(EXT.basicConstraints)
  if (!value) return undefined
  const items = children(exactNode(value.value, 0x30))
  let ca = false
  let pathLength: number | undefined
  for (const item of items) {
    if (item.tag === 0x01) {
      if (item.content.length !== 1 || ![0, 0xff].includes(item.content[0])) throw new Error('BASIC_CONSTRAINTS_INVALID')
      ca = item.content[0] === 0xff
    } else if (item.tag === 0x02) pathLength = Number(decodeInteger(item))
    else throw new Error('BASIC_CONSTRAINTS_INVALID')
  }
  if (!ca && pathLength !== undefined) throw new Error('BASIC_CONSTRAINTS_INVALID')
  return { ca, pathLength }
}

export function keyUsage(certificate: ParsedCertificate): Set<number> {
  const value = certificate.extensions.get(EXT.keyUsage)
  if (!value) return new Set()
  const node = exactNode(value.value, 0x03)
  if (!node.content.length || node.content[0] > 7) throw new Error('KEY_USAGE_INVALID')
  const result = new Set<number>()
  for (let index = 0; index < node.content.length - 1; index += 1) {
    const byte = node.content[index + 1]
    for (let bit = 0; bit < 8; bit += 1) if (byte & (1 << (7 - bit))) result.add(index * 8 + bit)
  }
  return result
}

export function extendedKeyUsage(certificate: ParsedCertificate): Set<string> {
  return new Set(extensionSequence(certificate, EXT.extendedKeyUsage).map((node) => {
    if (node.tag !== 0x06) throw new Error('EKU_INVALID')
    return decodeOid(node.content)
  }))
}

export interface AlternativeNames { dnsNames: string[]; ipAddresses: string[]; uris: string[]; emailAddresses: string[] }

export function subjectAltNames(certificate: ParsedCertificate): AlternativeNames {
  const value = certificate.extensions.get(EXT.subjectAltName)
  const result: AlternativeNames = { dnsNames: [], ipAddresses: [], uris: [], emailAddresses: [] }
  if (!value) return result
  for (const node of extensionSequence(certificate, EXT.subjectAltName)) {
    const text = node.content.toString('ascii')
    if (node.tag === 0x81) result.emailAddresses.push(text)
    else if (node.tag === 0x82) result.dnsNames.push(text.toLowerCase())
    else if (node.tag === 0x86) result.uris.push(text)
    else if (node.tag === 0x87) {
      if (node.content.length === 4) result.ipAddresses.push([...node.content].join('.'))
      else if (node.content.length === 16) result.ipAddresses.push(node.content.toString('hex').match(/.{4}/g)!.join(':').replace(/(^|:)0{1,3}/g, '$1'))
      else throw new Error('SAN_IP_INVALID')
    } else if (node.tag & 0x20) throw new Error('SAN_CONSTRUCTED_INVALID')
  }
  return result
}

export function authorityInfo(certificate: ParsedCertificate): { ocsp: string[]; caIssuers: string[] } {
  const result = { ocsp: [] as string[], caIssuers: [] as string[] }
  for (const description of extensionSequence(certificate, EXT.authorityInfoAccess)) {
    const [method, location, ...rest] = children(description, 0x30)
    if (!method || !location || rest.length || method.tag !== 0x06 || location.tag !== 0x86) throw new Error('AIA_INVALID')
    const url = location.content.toString('ascii')
    const identifier = decodeOid(method.content)
    if (identifier === '1.3.6.1.5.5.7.48.1') result.ocsp.push(url)
    if (identifier === '1.3.6.1.5.5.7.48.2') result.caIssuers.push(url)
  }
  return result
}

export function verifyChain(chain: ParsedCertificate[], trustAnchors: ParsedCertificate[], options: ChainVerificationOptions = {}): { valid: boolean; errors: string[] } {
  const errors: string[] = []
  const now = options.now ?? new Date()
  if (!chain.length || !trustAnchors.length) return { valid: false, errors: ['EMPTY_CHAIN_OR_TRUST_STORE'] }
  const path = [...chain]
  const last = path[path.length - 1]
  const selfIssued = last.issuerDer.equals(last.subjectDer)
  const anchor = trustAnchors.find((candidate) => candidate.der.equals(last.der))
    ?? (!selfIssued ? trustAnchors.find((candidate) => candidate.subjectDer.equals(last.issuerDer)) : undefined)
  if (!anchor) errors.push('UNTRUSTED_ROOT')
  else if (!anchor.der.equals(last.der)) path.push(anchor)
  for (let index = 0; index < path.length; index += 1) {
    const certificate = path[index]
    if (now < certificate.notBefore || now > certificate.notAfter) errors.push(`CERTIFICATE_${index}_NOT_CURRENTLY_VALID`)
    if (certificate.signatureAlgorithm.pqc) {
      const usage = keyUsage(certificate)
      for (const forbidden of [3, 2, 4, 7, 8]) if (usage.has(forbidden)) errors.push(`CERTIFICATE_${index}_PQC_KEY_USAGE_FORBIDDEN`)
    }
    if (index === path.length - 1) {
      if (!certificate.issuerDer.equals(certificate.subjectDer)) errors.push('ROOT_NOT_SELF_ISSUED')
      if (!verifyCertificateSignature(certificate, certificate) || options.independentVerifier?.(certificate, certificate) === false) errors.push('ROOT_SIGNATURE_INVALID')
      continue
    }
    const issuer = path[index + 1]
    const constraints = basicConstraints(issuer)
    if (!constraints?.ca) errors.push(`ISSUER_${index + 1}_NOT_CA`)
    if (!keyUsage(issuer).has(5)) errors.push(`ISSUER_${index + 1}_KEY_CERT_SIGN_MISSING`)
    if (constraints?.pathLength !== undefined && path.slice(1, index + 1).filter((item) => basicConstraints(item)?.ca).length > constraints.pathLength) errors.push(`ISSUER_${index + 1}_PATH_LENGTH_EXCEEDED`)
    if (!certificate.issuerDer.equals(issuer.subjectDer)) errors.push(`CERTIFICATE_${index}_ISSUER_NAME_MISMATCH`)
    const aki = certificate.extensions.get(EXT.authorityKeyIdentifier)
    if (options.requireAki && !aki) errors.push(`CERTIFICATE_${index}_AKI_MISSING`)
    const ski = issuer.extensions.get(EXT.subjectKeyIdentifier)
    if (aki && ski) {
      const items = children(exactNode(aki.value, 0x30))
      const keyId = items.find((item) => item.tag === 0x80)
      if (!keyId || !keyId.content.equals(exactNode(ski.value, 0x04).content)) errors.push(`CERTIFICATE_${index}_AKI_SKI_MISMATCH`)
    }
    if (!verifyCertificateSignature(certificate, issuer)) errors.push(`CERTIFICATE_${index}_SIGNATURE_INVALID`)
    if (options.independentVerifier?.(certificate, issuer) === false) errors.push(`CERTIFICATE_${index}_INDEPENDENT_SIGNATURE_INVALID`)
  }
  return { valid: errors.length === 0, errors }
}

export function certificatePem(certificate: ParsedCertificate): string {
  return pem('CERTIFICATE', certificate.der)
}

export function serialDer(serial: bigint): Buffer {
  return der(0x02, integerContent(serial))
}
