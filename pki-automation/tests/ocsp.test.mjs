import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { createServer } from 'node:http'
import {
  createCertId, createOcspError, createOcspRequest, createOcspResponse, createOcspServer, fetchAndVerifyOcsp,
  OcspCache, parseOcspRequest, RevocationStore, verifyOcspResponse,
} from '../dist/ocsp.js'
import { EKU, EXT, issueCertificate } from '../dist/x509.js'
import { oid } from '../dist/der.js'
import { close, listen, makeChain, provider, rewriteCertificate, testNow, validity } from './helpers.mjs'

function directResponse(chain, request, overrides = {}) {
  return createOcspResponse({
    issuer: chain.root, responderKey: chain.rootKey, certId: request.certId,
    nonce: request.nonce, status: { status: 'good' }, now: testNow, ...overrides,
  })
}

function delegated(chain) {
  const responderKey = provider.generate('ecdsa-p256-sha256')
  const responderCertificate = issueCertificate({
    subject: { commonName: 'M2PQC test delegated OCSP responder' },
    publicKey: responderKey.publicKey, issuerKey: chain.rootKey, issuerCertificate: chain.root,
    ...validity, usages: ['ocspSigning'], ocspNoCheck: true, serial: 3001n,
  })
  return { responderKey, responderCertificate }
}

test('OCSP direct responder returns good, revoked, and unknown without fail-open behavior', () => {
  const chain = makeChain()
  const other = makeChain()
  const store = new RevocationStore(chain.root, [chain.leaf])
  assert.deepEqual(store.status(createCertId(chain.leaf, chain.root)), { status: 'good' })
  const revocationTime = new Date('2026-12-30T10:00:00Z')
  store.revoke(chain.leaf.serial, revocationTime, 1)
  assert.deepEqual(store.status(createCertId(chain.leaf, chain.root)), { status: 'revoked', revocationTime, reason: 1 })
  assert.deepEqual(store.status(createCertId(other.leaf, other.root)), { status: 'unknown' })
  const request = createOcspRequest(chain.leaf, chain.root)
  const revoked = directResponse(chain, request, { status: store.status(request.certId) })
  const verified = verifyOcspResponse(revoked, chain.leaf, chain.root, { nonce: request.nonce, now: testNow })
  assert.equal(verified.status.status, 'revoked')
  assert.equal(verified.responder, 'issuer')
})

test('OCSP accepts an authorized delegated responder with ocspNoCheck', () => {
  const chain = makeChain()
  const delegate = delegated(chain)
  const request = createOcspRequest(chain.leaf, chain.root)
  const response = directResponse(chain, request, delegate)
  const verified = verifyOcspResponse(response, chain.leaf, chain.root, { nonce: request.nonce, now: testNow })
  assert.equal(verified.responder, 'delegated')
  assert.equal(verified.status.status, 'good')
})

test('OCSP rejects mismatched or missing nonces', () => {
  const chain = makeChain()
  const request = createOcspRequest(chain.leaf, chain.root)
  assert.throws(() => verifyOcspResponse(directResponse(chain, request, { nonce: randomBytes(32) }), chain.leaf, chain.root, { nonce: request.nonce, now: testNow }), /OCSP_NONCE_MISMATCH/)
  assert.throws(() => verifyOcspResponse(directResponse(chain, request, { nonce: undefined }), chain.leaf, chain.root, { nonce: request.nonce, now: testNow }), /OCSP_NONCE_MISMATCH/)
})

test('OCSP rejects a response for the wrong CertID', () => {
  const chain = makeChain()
  const other = makeChain()
  const request = createOcspRequest(chain.leaf, chain.root)
  const response = directResponse(chain, request, { certId: createCertId(other.leaf, other.root) })
  assert.throws(() => verifyOcspResponse(response, chain.leaf, chain.root, { nonce: request.nonce, now: testNow }), /OCSP_CERT_ID_MISMATCH/)
})

test('OCSP rejects stale, future, and expired response times', () => {
  const chain = makeChain()
  const request = createOcspRequest(chain.leaf, chain.root)
  const options = { nonce: request.nonce, now: testNow }
  assert.throws(() => verifyOcspResponse(directResponse(chain, request, {
    thisUpdate: new Date(testNow.getTime() - 48 * 3600_000), nextUpdate: new Date(testNow.getTime() + 3600_000),
  }), chain.leaf, chain.root, options), /OCSP_THIS_UPDATE_STALE_OR_FUTURE/)
  assert.throws(() => verifyOcspResponse(directResponse(chain, request, {
    thisUpdate: new Date(testNow.getTime() + 3600_000), nextUpdate: new Date(testNow.getTime() + 7200_000),
  }), chain.leaf, chain.root, options), /OCSP_THIS_UPDATE_STALE_OR_FUTURE/)
  assert.throws(() => verifyOcspResponse(directResponse(chain, request, {
    thisUpdate: new Date(testNow.getTime() - 7200_000), nextUpdate: new Date(testNow.getTime() - 3600_000),
  }), chain.leaf, chain.root, options), /OCSP_NEXT_UPDATE_EXPIRED/)
  assert.throws(() => verifyOcspResponse(directResponse(chain, request, { now: new Date(testNow.getTime() - 48 * 3600_000) }), chain.leaf, chain.root, options), /OCSP_PRODUCED_AT_OUTSIDE_ACCEPTANCE_WINDOW/)
})

test('OCSP rejects bad signatures and unknown responder identities', () => {
  const chain = makeChain()
  const request = createOcspRequest(chain.leaf, chain.root)
  const damaged = Buffer.from(directResponse(chain, request))
  damaged[damaged.length - 1] ^= 1
  assert.throws(() => verifyOcspResponse(damaged, chain.leaf, chain.root, { nonce: request.nonce, now: testNow }), /OCSP_SIGNATURE_INVALID/)
  const wrongIdentity = Buffer.from(directResponse(chain, request))
  const responderId = createHash('sha1').update(chain.root.subjectPublicKey).digest()
  const offset = wrongIdentity.indexOf(responderId)
  assert.ok(offset >= 0)
  wrongIdentity[offset] ^= 1
  assert.throws(() => verifyOcspResponse(wrongIdentity, chain.leaf, chain.root, { nonce: request.nonce, now: testNow }), /OCSP_RESPONDER_IDENTITY_MISMATCH/)
})

test('OCSP rejects an embedded delegate without OCSP signing authorization', () => {
  const chain = makeChain()
  const delegate = delegated(chain)
  const request = createOcspRequest(chain.leaf, chain.root)
  const response = Buffer.from(directResponse(chain, request, delegate))
  const identifier = oid(EKU.ocspSigning)
  const offset = response.indexOf(identifier)
  assert.ok(offset >= 0)
  response[offset + identifier.length - 1] = 1 // Same-length serverAuth OID; EKU fails before delegate path checks.
  assert.throws(() => verifyOcspResponse(response, chain.leaf, chain.root, { nonce: request.nonce, now: testNow }), /OCSP_RESPONDER_NOT_AUTHORIZED/)
})

test('OCSP rejects a delegate without ocspNoCheck and direct responder key mismatches', () => {
  const chain = makeChain()
  const delegate = delegated(chain)
  const noCheckRemoved = rewriteCertificate(delegate.responderCertificate, chain.rootKey, (entries) => entries.filter((entry) => {
    return !entry.raw.includes(oid(EXT.ocspNoCheck))
  }))
  const request = createOcspRequest(chain.leaf, chain.root)
  const response = directResponse(chain, request, { responderKey: delegate.responderKey, responderCertificate: noCheckRemoved })
  assert.throws(() => verifyOcspResponse(response, chain.leaf, chain.root, { nonce: request.nonce, now: testNow }), /OCSP_RESPONDER_REVOCATION_UNRESOLVED/)
  assert.throws(() => directResponse(chain, request, { responderKey: provider.generate('ecdsa-p256-sha256') }), /OCSP_DIRECT_RESPONDER_KEY_MISMATCH/)
})

test('OCSP HTTP POST, GET, and verified-response caching work with real servers', async (t) => {
  const chain = makeChain()
  const store = new RevocationStore(chain.root, [chain.leaf])
  const server = createOcspServer(store, chain.rootKey)
  let requests = 0
  server.on('request', () => { requests++ })
  const base = await listen(server)
  t.after(() => close(server))
  const request = createOcspRequest(chain.leaf, chain.root)
  const cache = new OcspCache()
  const first = await fetchAndVerifyOcsp(`${base}/ocsp`, request, chain.leaf, chain.root, { cache })
  const second = await fetchAndVerifyOcsp(`${base}/ocsp`, request, chain.leaf, chain.root, { cache })
  assert.equal(first.status.status, 'good')
  assert.equal(second.status.status, 'good')
  assert.equal(requests, 1)
  const getRequest = createOcspRequest(chain.leaf, chain.root)
  const get = await fetch(`${base}/${encodeURIComponent(getRequest.der.toString('base64url'))}`, { headers: { accept: 'application/ocsp-response' } })
  assert.equal(get.status, 200)
  assert.equal(get.headers.get('content-type'), 'application/ocsp-response')
  const verified = verifyOcspResponse(Buffer.from(await get.arrayBuffer()), chain.leaf, chain.root, { nonce: getRequest.nonce })
  assert.equal(verified.status.status, 'good')
})

test('OCSP HTTP rejects wrong content types and oversized responses', async (t) => {
  const chain = makeChain()
  const server = createServer((request, response) => {
    if (request.url === '/wrong-type') {
      response.writeHead(200, { 'content-type': 'text/plain' }).end('not OCSP')
    } else {
      response.writeHead(200, { 'content-type': 'application/ocsp-response' }).end(Buffer.alloc(256 * 1024 + 1))
    }
  })
  const base = await listen(server)
  t.after(() => close(server))
  await assert.rejects(fetchAndVerifyOcsp(`${base}/wrong-type`, createOcspRequest(chain.leaf, chain.root), chain.leaf, chain.root), /OCSP_HTTP_RESPONSE_INVALID/)
  await assert.rejects(fetchAndVerifyOcsp(`${base}/oversized`, createOcspRequest(chain.leaf, chain.root), chain.leaf, chain.root), /OCSP_RESPONSE_TOO_LARGE/)
})

test('OCSP ML-DSA responses require explicit private-trust opt-in', () => {
  const chain = makeChain('ml-dsa-44')
  const request = createOcspRequest(chain.leaf, chain.root)
  const response = directResponse(chain, request)
  assert.throws(() => verifyOcspResponse(response, chain.leaf, chain.root, { nonce: request.nonce, now: testNow }), /OCSP_PQC_NOT_ENABLED/)
  const verified = verifyOcspResponse(response, chain.leaf, chain.root, { nonce: request.nonce, now: testNow, allowPqc: true })
  assert.equal(verified.status.status, 'good')
})

test('OCSP request parsing and unsuccessful responses fail closed', () => {
  const chain = makeChain()
  const request = createOcspRequest(chain.leaf, chain.root)
  const parsed = parseOcspRequest(request.der)
  assert.equal(parsed.certId.der.equals(request.certId.der), true)
  assert.equal(parsed.nonce.equals(request.nonce), true)
  assert.throws(() => verifyOcspResponse(createOcspError(2), chain.leaf, chain.root, { nonce: request.nonce, now: testNow }), /OCSP_RESPONSE_NOT_SUCCESSFUL/)
  assert.throws(() => createOcspRequest(chain.leaf, chain.root, Buffer.alloc(8)), /OCSP_NONCE_LENGTH_INVALID/)
})
