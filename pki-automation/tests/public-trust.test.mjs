import test from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync, sign as nodeSign } from 'node:crypto'
import { EXT, issueCertificate, parseCertificate, verifyCertificateSignature, verifyChain } from '../dist/x509.js'
import { bitString, boolean, children, decodeOid, exactNode, nullValue, octetString, oid, sequence } from '../dist/der.js'
import { hostnameMatches, lintChain } from '../dist/public-trust.js'
import { makeChain, provider, rewriteCertificate, testNow, validity } from './helpers.mjs'

const extensionId = (entry) => decodeOid(children(entry, 0x30)[0].content)
const without = (certificate, key, ids) => rewriteCertificate(certificate, key, (entries) => entries.filter((entry) => !ids.includes(extensionId(entry))))

function has(result, code) {
  return result.findings.some((finding) => finding.code === code && finding.severity === 'error')
}

test('public-chain lint passes only when evidence is present and leaves CT verification explicit', () => {
  const { leaf, root, rootKey } = makeChain()
  const withEvidence = rewriteCertificate(leaf, rootKey, (entries) => [
    ...entries,
    sequence(oid('1.3.6.1.4.1.11129.2.4.2'), octetString(octetString(Buffer.from([0])))),
  ])
  const result = lintChain([withEvidence, root], [root], { now: testNow, hostname: 'service.example.test', publicTrust: true })
  assert.equal(result.result, 'PASS', JSON.stringify(result.findings))
  assert.equal(result.ct.evidencePresent, true)
  assert.equal(result.ct.cryptographicVerification, 'not-implemented')
  assert.ok(result.findings.some((finding) => finding.code === 'CT_EVIDENCE_PRESENT_NOT_VERIFIED'))
})

test('hostname and wildcard matching reject wrong names and partial-label wildcards', () => {
  const { leaf, root } = makeChain('ecdsa-p256-sha256', {
    subject: { commonName: 'wildcard', dnsNames: ['*.example.test'] },
  })
  assert.equal(hostnameMatches(leaf, 'api.example.test'), true)
  assert.equal(hostnameMatches(leaf, 'deep.api.example.test'), false)
  assert.equal(hostnameMatches(leaf, 'example.test'), false)
  assert.equal(has(lintChain([leaf, root], [root], { now: testNow, hostname: 'deep.api.example.test' }), 'HOSTNAME_MISMATCH'), true)
  const ipChain = makeChain('ecdsa-p256-sha256', { subject: { commonName: 'ipv6', ipAddresses: ['2001:db8::1'] } })
  assert.equal(hostnameMatches(ipChain.leaf, '2001:0db8:0:0:0:0:0:1'), true)
})

test('public lint rejects missing SAN, EKU, AIA, SKI, and AKI', () => {
  const { leaf, root, rootKey } = makeChain()
  const stripped = without(leaf, rootKey, [EXT.subjectAltName, EXT.extendedKeyUsage, EXT.authorityInfoAccess, EXT.subjectKeyIdentifier, EXT.authorityKeyIdentifier])
  const result = lintChain([stripped, root], [root], { now: testNow, publicTrust: true })
  for (const code of ['SAN_REQUIRED', 'SERVER_AUTH_REQUIRED', 'CA_ISSUERS_REQUIRED', 'OCSP_AIA_REQUIRED', 'KEY_IDENTIFIER_MISSING', 'CERTIFICATE_0_AKI_MISSING', 'CT_EVIDENCE_MISSING']) {
    assert.equal(has(result, code), true, code)
  }
  assert.equal(result.result, 'FAIL')
})

test('public lint rejects an issuer without SKI', () => {
  const { leaf, root, rootKey } = makeChain()
  const modifiedRoot = without(root, rootKey, [EXT.subjectKeyIdentifier])
  const result = lintChain([leaf, modifiedRoot], [modifiedRoot], { now: testNow })
  assert.equal(has(result, 'ISSUER_SKI_MISSING'), true)
})

test('public lint rejects expired and not-yet-valid chains', () => {
  const { leaf, root } = makeChain()
  assert.equal(has(lintChain([leaf, root], [root], { now: new Date('2028-01-01T00:00:00Z') }), 'CERTIFICATE_0_NOT_CURRENTLY_VALID'), true)
  assert.equal(has(lintChain([leaf, root], [root], { now: new Date('2026-01-01T00:00:00Z') }), 'CERTIFICATE_0_NOT_CURRENTLY_VALID'), true)
})

test('public lint rejects unknown critical extensions', () => {
  const { leaf, root, rootKey } = makeChain()
  const unknown = rewriteCertificate(leaf, rootKey, (entries) => [
    ...entries, sequence(oid('1.3.6.1.4.1.55555.1'), boolean(true), octetString(nullValue())),
  ])
  assert.equal(has(lintChain([unknown, root], [root], { now: testNow }), 'UNKNOWN_CRITICAL_EXTENSION'), true)
})

test('public-trust mode fails closed when CT evidence is absent', () => {
  const { leaf, root } = makeChain()
  const result = lintChain([leaf, root], [root], { now: testNow, publicTrust: true })
  assert.equal(result.result, 'FAIL')
  assert.equal(has(result, 'CT_EVIDENCE_MISSING'), true)
  assert.equal(result.ct.cryptographicVerification, 'not-implemented')
})


function rsaSha1Certificate(certificate, signingKey) {
  const [tbs] = children(exactNode(certificate.der, 0x30))
  const items = children(tbs)
  const algorithm = sequence(oid('1.2.840.113549.1.1.5'), nullValue())
  items[2] = { ...items[2], raw: algorithm }
  const modifiedTbs = sequence(...items.map((item) => item.raw))
  const signature = nodeSign('sha1', modifiedTbs, signingKey.privateKey)
  return parseCertificate(sequence(modifiedTbs, algorithm, bitString(signature)))
}

test('legacy RSA-SHA1 chains are parsed with explicit leaf and root policy', () => {
  const { leaf, root, rootKey } = makeChain('rsa-sha256')
  const sha1Leaf = rsaSha1Certificate(leaf, rootKey)
  assert.equal(sha1Leaf.signatureAlgorithm.id, 'rsa-sha1')
  assert.equal(verifyCertificateSignature(sha1Leaf, root), true)
  assert.equal(verifyChain([sha1Leaf, root], [root], { now: testNow }).valid, true)
  const leafResult = lintChain([sha1Leaf, root], [root], { now: testNow })
  assert.equal(has(leafResult, 'SHA1_SIGNATURE_DEPRECATED'), true)
  assert.equal(leafResult.result, 'FAIL')

  const sha1Root = rsaSha1Certificate(root, rootKey)
  assert.equal(verifyCertificateSignature(sha1Root, sha1Root), true)
  assert.equal(verifyChain([leaf, sha1Root], [sha1Root], { now: testNow }).valid, true)
  const rootResult = lintChain([leaf, sha1Root], [sha1Root], { now: testNow })
  assert.ok(rootResult.findings.some((finding) => finding.code === 'LEGACY_ROOT_SHA1_SIGNATURE' && finding.severity === 'warning'))
  assert.equal(has(rootResult, 'SHA1_SIGNATURE_DEPRECATED'), false)
  assert.equal(rootResult.result, 'PASS', JSON.stringify(rootResult.findings))
})


function ecdsaSha384Certificate(certificate, signingKey) {
  const [tbs] = children(exactNode(certificate.der, 0x30))
  const items = children(tbs)
  const algorithm = sequence(oid('1.2.840.10045.4.3.3'))
  items[2] = { ...items[2], raw: algorithm }
  const modifiedTbs = sequence(...items.map((item) => item.raw))
  const signature = nodeSign('sha384', modifiedTbs, signingKey.privateKey)
  return parseCertificate(sequence(modifiedTbs, algorithm, bitString(signature)))
}

test('ECDSA SHA384 signatures and P384 SPKIs verify without enabling issuance', () => {
  const { leaf, root, rootKey } = makeChain('ecdsa-p256-sha256')
  const sha384Leaf = ecdsaSha384Certificate(leaf, rootKey)
  assert.equal(sha384Leaf.signatureAlgorithm.id, 'ecdsa-p384-sha384')
  assert.equal(sha384Leaf.signatureAlgorithm.oid, '1.2.840.10045.4.3.3')
  assert.equal(verifyCertificateSignature(sha384Leaf, root), true)
  assert.equal(verifyChain([sha384Leaf, root], [root], { now: testNow }).valid, true)
  assert.equal(lintChain([sha384Leaf, root], [root], { now: testNow }).result, 'PASS')

  const p384 = generateKeyPairSync('ec', { namedCurve: 'secp384r1' })
  const p384Leaf = issueCertificate({
    subject: { commonName: 'p384.example.test', dnsNames: ['p384.example.test'] },
    publicKey: p384.publicKey, issuerKey: rootKey, issuerCertificate: root, ...validity,
  }, provider)
  assert.equal(p384Leaf.publicKeyAlgorithm.id, 'ecdsa-p384-sha384')
  const imported = provider.publicFromSpki('ecdsa-p384-sha384', p384Leaf.spkiDer)
  assert.equal(imported.asymmetricKeyDetails.namedCurve, 'secp384r1')
  const message = Buffer.from('P384 verification fixture')
  const signature = nodeSign('sha384', message, p384.privateKey)
  assert.equal(provider.verify('ecdsa-p384-sha384', imported, message, signature), true)
  assert.throws(() => provider.generate('ecdsa-p384-sha384'), /ALGORITHM_VERIFY_ONLY/)
})
