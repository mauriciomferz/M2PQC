import { isIP } from 'node:net'
import {
  authorityInfo, basicConstraints, EKU, EXT, extendedKeyUsage, keyUsage, subjectAltNames, verifyChain,
  type ParsedCertificate,
} from './x509.js'

export interface LintFinding { code: string; severity: 'error' | 'warning' | 'info'; certificate: number; detail: string }
export interface ChainLintResult { result: 'PASS' | 'FAIL'; findings: LintFinding[]; ct: { evidencePresent: boolean; cryptographicVerification: 'not-implemented' } }

function canonicalIp(address: string): string | undefined {
  if (!isIP(address)) return undefined
  if (isIP(address) === 4) return address
  return new URL(`http://[${address}]/`).hostname.replace(/^\[|\]$/g, '')
}

function wildcardMatch(pattern: string, hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, '')
  const candidate = pattern.toLowerCase().replace(/\.$/, '')
  const hostIp = canonicalIp(host)
  const candidateIp = canonicalIp(candidate)
  if (hostIp || candidateIp) return hostIp !== undefined && hostIp === candidateIp
  if (!candidate.includes('*')) return host === candidate
  if (!candidate.startsWith('*.') || candidate.slice(2).includes('*')) return false
  const suffix = candidate.slice(1)
  return host.endsWith(suffix) && host.slice(0, -suffix.length).length > 0 && !host.slice(0, -suffix.length).includes('.')
}

export function hostnameMatches(certificate: ParsedCertificate, hostname: string): boolean {
  const names = subjectAltNames(certificate)
  return names.dnsNames.some((name) => wildcardMatch(name, hostname)) || names.ipAddresses.some((address) => wildcardMatch(address, hostname))
}

const understoodCritical = new Set([EXT.basicConstraints, EXT.keyUsage, EXT.subjectAltName, EXT.extendedKeyUsage, EXT.cRLDistributionPoints, '2.5.29.30', '2.5.29.32', '2.5.29.54'])

export function lintChain(chain: ParsedCertificate[], trustAnchors: ParsedCertificate[], options: { hostname?: string; now?: Date; publicTrust?: boolean; nativePathValidated?: boolean } = {}): ChainLintResult {
  const findings: LintFinding[] = []
  const add = (code: string, certificate: number, detail: string, severity: LintFinding['severity'] = 'error') => findings.push({ code, severity, certificate, detail })
  if (!chain.length) {
    add('EMPTY_CHAIN', 0, 'No certificates supplied.')
    return { result: 'FAIL', findings, ct: { evidencePresent: false, cryptographicVerification: 'not-implemented' } }
  }
  const leaf = chain[0]
  const now = options.now ?? new Date()
  const names = subjectAltNames(leaf)
  if (![...names.dnsNames, ...names.ipAddresses].length) add('SAN_REQUIRED', 0, 'TLS leaf lacks DNS/IP subject alternative names.')
  if (options.hostname && !hostnameMatches(leaf, options.hostname)) add('HOSTNAME_MISMATCH', 0, `Certificate does not match ${options.hostname}.`)
  if (basicConstraints(leaf)?.ca) add('LEAF_IS_CA', 0, 'TLS leaf has CA basic constraints.')
  if (!keyUsage(leaf).has(0)) add('DIGITAL_SIGNATURE_REQUIRED', 0, 'TLS leaf lacks digitalSignature.')
  if (!extendedKeyUsage(leaf).has(EKU.serverAuth)) add('SERVER_AUTH_REQUIRED', 0, 'TLS leaf lacks serverAuthentication EKU.')
  for (const extension of [EXT.subjectKeyIdentifier, EXT.authorityKeyIdentifier]) if (!leaf.extensions.has(extension)) add('KEY_IDENTIFIER_MISSING', 0, `TLS leaf lacks ${extension === EXT.subjectKeyIdentifier ? 'SKI' : 'AKI'}.`)
  if (leaf.notAfter.getTime() - leaf.notBefore.getTime() > 398 * 86400_000) add('LEAF_VALIDITY_TOO_LONG', 0, 'TLS leaf exceeds 398-day local policy.')
  const aia = authorityInfo(leaf)
  if (options.publicTrust && !aia.caIssuers.length) add('CA_ISSUERS_REQUIRED', 0, 'Public-trust leaf lacks caIssuers AIA.')
  if (options.publicTrust && !aia.ocsp.length) add('OCSP_AIA_REQUIRED', 0, 'Public-trust leaf lacks OCSP AIA.')
  chain.forEach((certificate, index) => {
    for (const extension of certificate.extensions.values()) {
      if (extension.critical && !understoodCritical.has(extension.oid)) add('UNKNOWN_CRITICAL_EXTENSION', index, `Unsupported critical extension ${extension.oid}.`)
    }
    if (certificate.signatureAlgorithm.id === 'rsa-sha1') {
      const selfSignedRoot = index === chain.length - 1 && certificate.issuerDer.equals(certificate.subjectDer)
      add(
        selfSignedRoot ? 'LEGACY_ROOT_SHA1_SIGNATURE' : 'SHA1_SIGNATURE_DEPRECATED',
        index,
        selfSignedRoot
          ? 'Self-signed root uses legacy RSA-SHA1; the native trusted path is still evaluated independently.'
          : 'Leaf or intermediate certificate uses deprecated RSA-SHA1.',
        selfSignedRoot ? 'warning' : 'error',
      )
    }
    if (index > 0) {
      const constraints = basicConstraints(certificate)
      if (!constraints?.ca) add('ISSUER_NOT_CA', index, 'Issuer lacks CA=true.')
      if (!keyUsage(certificate).has(5)) add('ISSUER_KEY_USAGE_INVALID', index, 'Issuer lacks keyCertSign.')
      if (!certificate.extensions.has(EXT.subjectKeyIdentifier)) add('ISSUER_SKI_MISSING', index, 'Issuer lacks SKI.')
    }
  })
  if (options.nativePathValidated) {
    add('NATIVE_TLS_PATH_VALIDATED', 0, 'Node TLS validated the presented path against the host system trust store.', 'info')
  } else {
    const verification = verifyChain(chain, trustAnchors, { now, requireAki: true })
    for (const error of verification.errors) add(error, 0, 'Path validation failed.')
  }
  const sct = leaf.extensions.get('1.3.6.1.4.1.11129.2.4.2')
  if (options.publicTrust && !sct) add('CT_EVIDENCE_MISSING', 0, 'No embedded SCT list; TLS extension or OCSP SCT evidence was not supplied.')
  if (sct) add('CT_EVIDENCE_PRESENT_NOT_VERIFIED', 0, 'Embedded SCT evidence is present but cryptographic/log inclusion verification is not implemented.', 'info')
  return {
    result: findings.some((finding) => finding.severity === 'error') ? 'FAIL' : 'PASS', findings,
    ct: { evidencePresent: Boolean(sct), cryptographicVerification: 'not-implemented' },
  }
}
