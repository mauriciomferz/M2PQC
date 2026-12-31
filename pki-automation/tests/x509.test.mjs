import test from 'node:test'
import assert from 'node:assert/strict'
import { X509Certificate, generateKeyPairSync } from 'node:crypto'
import { OpenSslProvider } from '../dist/provider.js'
import { ALGORITHMS, algorithmForId } from '../dist/algorithms.js'
import {
  EXT, algorithmIdentifier, certificatePem, extendedKeyUsage, issueCertificate, keyUsage, parseCertificate,
  subjectAltNames, verifyCertificateSignature, verifyChain,
} from '../dist/x509.js'
import { verifyWithNoble } from '../dist/noble-verifier.js'
import { bitString, children, der, exactNode, nullValue, oid, sequence } from '../dist/der.js'

const provider = new OpenSslProvider()
const now = new Date('2026-12-30T00:00:00Z')
const validity = { notBefore: new Date('2026-12-29T00:00:00Z'), notAfter: new Date('2027-12-29T00:00:00Z') }

function makeChain(algorithm) {
  const rootKey = provider.generate(algorithm)
  const leafKey = provider.generate(algorithm)
  const root = issueCertificate({
    subject: { commonName: `M2PQC ${algorithm} test root`, organization: 'M2PQC test only' },
    publicKey: rootKey.publicKey, issuerKey: rootKey, ...validity, isCa: true, pathLength: 1, serial: 1001n,
  }, provider)
  const leaf = issueCertificate({
    subject: { commonName: 'service.example.test', dnsNames: ['service.example.test'], ipAddresses: ['127.0.0.1'] },
    publicKey: leafKey.publicKey, issuerKey: rootKey, issuerCertificate: root, ...validity,
    ocspUrl: 'http://ocsp.example.test/', caIssuersUrl: 'http://ca.example.test/root.der', serial: 1002n,
  }, provider)
  return { rootKey, leafKey, root, leaf }
}

test('algorithm registry maps every pure ML-DSA and SLH-DSA RFC OID', () => {
  assert.equal(ALGORITHMS.length, 23)
  assert.equal(algorithmForId('ml-dsa-44').oid, '2.16.840.1.101.3.4.3.17')
  assert.equal(algorithmForId('ml-dsa-65').oid, '2.16.840.1.101.3.4.3.18')
  assert.equal(algorithmForId('ml-dsa-87').oid, '2.16.840.1.101.3.4.3.19')
  ALGORITHMS.filter((item) => item.family === 'SLH-DSA').forEach((item, index) => {
    assert.equal(item.oid, `2.16.840.1.101.3.4.3.${20 + index}`)
    assert.equal(algorithmIdentifier(item).length, 13)
  })
  assert.equal(algorithmIdentifier(algorithmForId('ml-dsa-65')).toString('hex'), '300b0609608648016503040312')
  assert.equal(algorithmIdentifier(algorithmForId('slh-dsa-sha2-128s')).toString('hex'), '300b0609608648016503040314')
})

test('classical chain interoperates with Node X.509 and enforces extensions', () => {
  const { root, leaf } = makeChain('ecdsa-p256-sha256')
  const nativeRoot = new X509Certificate(certificatePem(root))
  const nativeLeaf = new X509Certificate(certificatePem(leaf))
  assert.equal(nativeLeaf.verify(nativeRoot.publicKey), true)
  assert.equal(nativeLeaf.checkIssued(nativeRoot), true)
  assert.deepEqual(subjectAltNames(leaf).dnsNames, ['service.example.test'])
  assert.equal(keyUsage(root).has(5), true)
  assert.equal(extendedKeyUsage(leaf).has('1.3.6.1.5.5.7.3.1'), true)
  assert.equal(leaf.extensions.has(EXT.authorityKeyIdentifier), true)
  assert.deepEqual(verifyChain([leaf, root], [root], { now, requireAki: true }), { valid: true, errors: [] })
})

test('all ML-DSA profiles produce dual-verified X.509 chains and reject tampering', () => {
  for (const algorithm of ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const { root, leaf, leafKey } = makeChain(algorithm)
    assert.equal(verifyWithNoble(root, root), true)
    assert.equal(verifyWithNoble(leaf, root), true)
    assert.equal(verifyChain([leaf, root], [root], { now, requireAki: true, independentVerifier: verifyWithNoble }).valid, true)
    assert.equal(leaf.subjectPublicKey.length, algorithmForId(algorithm).publicKeyBytes)
    assert.equal(leaf.signature.length, algorithmForId(algorithm).signatureBytes)
    const altered = Buffer.from(leaf.der)
    altered[altered.length - 1] ^= 1
    const tampered = parseCertificate(altered)
    assert.equal(verifyCertificateSignature(tampered, root), false)
    assert.equal(verifyWithNoble(tampered, root), false)
    const other = makeChain(algorithm).root
    assert.equal(verifyCertificateSignature(leaf, other), false)
  }
})

test('representative SHA2 and SHAKE SLH-DSA certificates verify independently', () => {
  for (const algorithm of ['slh-dsa-sha2-128s', 'slh-dsa-shake-128f']) {
    const { root, leaf } = makeChain(algorithm)
    assert.equal(verifyCertificateSignature(leaf, root), true)
    assert.equal(verifyWithNoble(leaf, root), true)
    assert.equal(verifyChain([leaf, root], [root], { independentVerifier: verifyWithNoble, now }).valid, true)
  }
})

test('PQC AlgorithmIdentifier parameters are rejected before verification', () => {
  const { leaf } = makeChain('ml-dsa-65')
  const root = exactNode(leaf.der)
  const [tbs, outer, signature] = children(root)
  const tbsItems = children(tbs)
  const withParameters = sequence(oid(algorithmForId('ml-dsa-65').oid), nullValue())
  tbsItems[2] = { ...tbsItems[2], raw: withParameters }
  const modifiedTbs = sequence(...tbsItems.map((item) => item.raw))
  assert.throws(() => parseCertificate(sequence(modifiedTbs, withParameters, signature.raw)), /PARAMETERS_MUST_BE_ABSENT/)
})

test('chain validation rejects missing AKI and untrusted roots while permitting explicit cross-family issuance', () => {
  const { root, leaf, rootKey, leafKey } = makeChain('ml-dsa-65')
  const rootNode = exactNode(leaf.der)
  const [tbs, outer] = children(rootNode)
  const tbsItems = children(tbs)
  const extensions = tbsItems.at(-1)
  const extensionList = exactNode(extensions.content)
  const retained = children(extensionList).filter((entry) => children(entry)[0] && !children(entry)[0].content.equals(oid(EXT.authorityKeyIdentifier).subarray(2)))
  tbsItems[tbsItems.length - 1] = { ...extensions, raw: der(0xa3, sequence(...retained.map((entry) => entry.raw))) }
  const modifiedTbs = sequence(...tbsItems.map((item) => item.raw))
  const signature = provider.sign('ml-dsa-65', rootKey.privateKey, modifiedTbs)
  const withoutAki = parseCertificate(sequence(modifiedTbs, outer.raw, bitString(signature)))
  assert.equal(verifyCertificateSignature(withoutAki, root), true)
  assert.equal(verifyChain([withoutAki, root], [root], { now, requireAki: true }).errors.includes('CERTIFICATE_0_AKI_MISSING'), true)
  assert.equal(verifyChain([leaf, root], [makeChain('ml-dsa-65').root], { now }).errors.includes('UNTRUSTED_ROOT'), true)
  const classicalKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  const crossFamilyLeaf = issueCertificate({
    subject: { commonName: 'cross-family.example.test', dnsNames: ['cross-family.example.test'] },
    publicKey: classicalKey.publicKey, issuerKey: rootKey, issuerCertificate: root, ...validity,
  })
  assert.equal(verifyCertificateSignature(crossFamilyLeaf, root), true)
  assert.throws(() => provider.sign('ml-dsa-65', classicalKey.privateKey, Buffer.from('wrong key')), /KEY_ALGORITHM_MISMATCH/)
})

test('SAN encoding round-trips IPv4, compressed IPv6, and full IPv6 addresses', () => {
  const key = provider.generate('ecdsa-p256-sha256')
  const leaf = issueCertificate({
    subject: { commonName: 'ip.example.test', dnsNames: ['ip.example.test'], ipAddresses: ['192.0.2.10', '::1', '2001:db8::1', '2001:0db8:0000:0000:0000:0000:0000:0002'] },
    publicKey: key.publicKey, issuerKey: key, ...validity, serial: 1100n,
  })
  assert.deepEqual(subjectAltNames(leaf).ipAddresses, ['192.0.2.10', '0:0:0:0:0:0:0:1', '2001:db8:0:0:0:0:0:1', '2001:db8:0:0:0:0:0:2'])
  const native = new X509Certificate(certificatePem(leaf))
  assert.match(native.subjectAltName, /IP Address:0:0:0:0:0:0:0:1/)
})


test('RSA-SHA1 is verification-only and cannot generate keys, sign, or issue certificates', () => {
  assert.throws(() => provider.generate('rsa-sha1'), /ALGORITHM_VERIFY_ONLY/)
  const rsa = provider.generate('rsa-sha256')
  assert.throws(() => provider.sign('rsa-sha1', rsa.privateKey, Buffer.from('forbidden')), /ALGORITHM_VERIFY_ONLY/)
  assert.throws(() => issueCertificate({
    subject: { commonName: 'sha1-forbidden.example.test' }, publicKey: rsa.publicKey,
    issuerKey: { ...rsa, algorithm: 'rsa-sha1' }, ...validity,
  }), /ALGORITHM_VERIFY_ONLY/)
})


test('additional RSA and ECDSA public-chain algorithms are verification-only', () => {
  const rsa = provider.generate('rsa-sha256')
  const ec = provider.generate('ecdsa-p256-sha256')
  for (const algorithm of ['rsa-sha384', 'rsa-sha512', 'ecdsa-p384-sha384', 'ecdsa-p521-sha512']) {
    assert.throws(() => provider.generate(algorithm), /ALGORITHM_VERIFY_ONLY/)
    const key = algorithm.startsWith('rsa-') ? rsa : ec
    assert.throws(() => provider.sign(algorithm, key.privateKey, Buffer.from('forbidden')), /ALGORITHM_VERIFY_ONLY/)
  }
})
