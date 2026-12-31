import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash, createPublicKey, verify } from 'node:crypto'
import { createServer } from 'node:http'
import { AcmeClient, retryAfterDelayMs } from '../dist/acme.js'
import { algorithmForOid } from '../dist/algorithms.js'
import { certificatePem, parseCertificate } from '../dist/x509.js'
import { bitString, children, decodeBitString, decodeOid, exactNode, integer, sequence } from '../dist/der.js'
import { close, listen, makeChain, provider, testNow } from './helpers.mjs'

function rawSignatureToDer(signature) {
  assert.equal(signature.length, 64)
  return sequence(
    integer(BigInt(`0x${signature.subarray(0, 32).toString('hex')}`)),
    integer(BigInt(`0x${signature.subarray(32).toString('hex')}`)),
  )
}

async function body(request) {
  const chunks = []
  let size = 0
  for await (const chunk of request) {
    size += chunk.length
    if (size > 64 * 1024) throw new Error('request too large')
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

async function fakeAcme(t, accountKey, options = {}) {
  const chain = makeChain()
  const state = {
    nonces: new Set(), nonceCount: 0, accountUrl: '', jwk: undefined, accountRequests: 0,
    orderRequests: 0, orderAttempts: 0, challengeRequests: 0, finalizeRequests: 0, certificateRequests: 0,
    finalized: false, badNonceReturned: false, postAsGet: 0, seenChallengeTypes: [],
  }
  let base = ''
  const server = createServer((request, response) => {
    void (async () => {
      const send = (status, value, headers = {}) => {
        const nonce = `nonce-${++state.nonceCount}`
        state.nonces.add(nonce)
        const bytes = Buffer.isBuffer(value) ? value : Buffer.from(typeof value === 'string' ? value : JSON.stringify(value ?? {}))
        response.writeHead(status, { 'replay-nonce': nonce, 'content-type': 'application/json', ...headers })
        response.end(request.method === 'HEAD' ? undefined : bytes)
      }
      try {
        const url = new URL(request.url, base)
        if (request.method === 'GET' && url.pathname === '/directory') {
          return send(200, {
            newNonce: `${base}/new-nonce`, newAccount: `${base}/new-account`,
            newOrder: options.crossOrigin ? 'https://outside.example.test/new-order' : `${base}/new-order`,
          })
        }
        if (request.method === 'HEAD' && url.pathname === '/new-nonce') return send(200, {})
        if (request.method !== 'POST') return send(405, { type: 'malformed', detail: 'POST required' })
        const jws = JSON.parse((await body(request)).toString('utf8'))
        assert.deepEqual(Object.keys(jws).sort(), ['payload', 'protected', 'signature'])
        const header = JSON.parse(Buffer.from(jws.protected, 'base64url').toString('utf8'))
        const payload = jws.payload ? JSON.parse(Buffer.from(jws.payload, 'base64url').toString('utf8')) : undefined
        assert.equal(header.alg, 'ES256')
        assert.equal(header.url, `${base}${url.pathname}`)
        assert.equal(state.nonces.has(header.nonce), true, 'nonce must be fresh')
        state.nonces.delete(header.nonce)
        if (url.pathname === '/new-order') state.orderAttempts++
        if (options.badNonce && url.pathname === '/new-order' && !state.badNonceReturned) {
          state.badNonceReturned = true
          return send(400, { type: 'urn:ietf:params:acme:error:badNonce', detail: 'injected retry' })
        }
        let publicKey
        if (url.pathname === '/new-account') {
          assert.ok(header.jwk)
          assert.equal(header.kid, undefined)
          state.jwk = header.jwk
          publicKey = createPublicKey({ key: header.jwk, format: 'jwk' })
        } else {
          assert.equal(header.kid, state.accountUrl)
          assert.equal(header.jwk, undefined)
          publicKey = accountKey.publicKey
        }
        const signed = `${jws.protected}.${jws.payload}`
        assert.equal(verify('sha256', Buffer.from(signed), publicKey, rawSignatureToDer(Buffer.from(jws.signature, 'base64url'))), true)
        if (url.pathname === '/new-account') {
          state.accountRequests++
          state.accountUrl = `${base}/account/1`
          assert.equal(payload.termsOfServiceAgreed, true)
          return send(201, { status: 'valid' }, { location: state.accountUrl })
        }
        if (url.pathname === '/new-order') {
          state.orderRequests++
          assert.deepEqual(payload.identifiers, [{ type: 'dns', value: 'service.example.test' }])
          return send(201, {
            status: 'pending', authorizations: [`${base}/authz/1`], finalize: `${base}/finalize/1`,
          }, { location: `${base}/order/1` })
        }
        if (url.pathname === '/authz/1') {
          if (payload === undefined) state.postAsGet++
          const status = options.invalidAuthorization && state.challengeRequests ? 'invalid' : state.challengeRequests ? 'valid' : 'pending'
          const type = options.challengeType ?? 'http-01'
          return send(200, {
            status, identifier: { type: 'dns', value: 'service.example.test' },
            error: status === 'invalid' ? { type: 'unauthorized', detail: 'injected authorization failure' } : undefined,
            challenges: [{ type, url: `${base}/challenge/1`, token: 'test-token', status: 'pending' }],
          }, { 'retry-after': '0' })
        }
        if (url.pathname === '/challenge/1') {
          state.challengeRequests++
          assert.deepEqual(payload, {})
          return send(200, { status: 'valid', type: 'http-01', token: 'test-token' })
        }
        if (url.pathname === '/order/1') {
          if (payload === undefined) state.postAsGet++
          const ready = state.challengeRequests > 0
          return send(200, {
            status: state.finalized ? 'valid' : ready ? 'ready' : 'pending',
            authorizations: [`${base}/authz/1`], finalize: `${base}/finalize/1`,
            certificate: state.finalized ? `${base}/certificate/1` : undefined,
          }, { 'retry-after': '0' })
        }
        if (url.pathname === '/finalize/1') {
          state.finalizeRequests++
          assert.ok(payload.csr)
          const csr = Buffer.from(payload.csr, 'base64url')
          const [requestInfo, algorithm, signature, ...rest] = children(exactNode(csr, 0x30))
          assert.equal(rest.length, 0)
          const profile = algorithmForOid(children(algorithm, 0x30)[0] ? decodeOid(children(algorithm, 0x30)[0].content) : '')
          assert.ok(profile)
          const key = provider.publicFromSpki(profile.id, children(requestInfo)[2].raw)
          assert.equal(provider.verify(profile.id, key, requestInfo.raw, decodeBitString(signature)), true)
          state.finalized = true
          return send(200, { status: 'processing' })
        }
        if (url.pathname === '/certificate/1') {
          state.certificateRequests++
          if (payload === undefined) state.postAsGet++
          return send(200, `${certificatePem(chain.leaf)}${certificatePem(chain.root)}`, { 'content-type': 'application/pem-certificate-chain' })
        }
        send(404, { type: 'notFound', detail: url.pathname })
      } catch (error) {
        send(500, { type: 'testServerError', detail: error.stack })
      }
    })().catch(() => {})
  })
  base = await listen(server)
  t.after(() => close(server))
  return { server, state, base, chain }
}

async function clientFor(t, options = {}, serverOptions = {}) {
  const accountKey = provider.generate('ecdsa-p256-sha256')
  const fixture = await fakeAcme(t, accountKey, serverOptions)
  const client = new AcmeClient({
    directoryUrl: `${fixture.base}/directory`, accountKey, allowLoopbackHttp: true,
    defaultPollMs: 0, timeoutMs: 2000, ...options,
  })
  await client.createAccount(['mailto:admin@example.test'])
  return { client, fixture, certificateKey: provider.generate('ecdsa-p256-sha256') }
}

const solver = (events = []) => ({
  async provision(challenge) {
    events.push(challenge)
    assert.match(challenge.keyAuthorization, /^test-token\./)
    return () => { challenge.cleaned = true }
  },
})

test('ACME completes validated HTTP-01 issuance with JWS, CSR, and certificate retrieval', async (t) => {
  const { client, fixture, certificateKey } = await clientFor(t)
  const events = []
  const result = await client.issue({ commonName: 'service.example.test', dnsNames: ['service.example.test'] }, certificateKey, { 'http-01': solver(events) })
  assert.equal(events.length, 1)
  assert.equal(events[0].cleaned, true)
  assert.equal(fixture.state.badNonceReturned, false)
  assert.equal(fixture.state.finalizeRequests, 1)
  assert.ok(fixture.state.postAsGet >= 3)
  assert.equal(parseCertificate(result.certificatePem).subject[0].value, 'service.example.test')
})

test('ACME completes DNS-01 and retries one badNonce without re-provisioning', async (t) => {
  const { client, fixture, certificateKey } = await clientFor(t, {}, { badNonce: true, challengeType: 'dns-01' })
  const events = []
  await client.issue({ dnsNames: ['service.example.test'] }, certificateKey, { 'dns-01': solver(events) })
  assert.equal(events.length, 1)
  assert.equal(events[0].type, 'dns-01')
  const expected = createHash('sha256').update(events[0].keyAuthorization).digest('base64url')
  assert.equal(events[0].dns01Value, expected)
  assert.equal(fixture.state.badNonceReturned, true)
  assert.equal(fixture.state.orderAttempts, 2)
})

test('ACME always cleans up a provisioned challenge after invalid authorization', async (t) => {
  const { client, certificateKey } = await clientFor(t, {}, { invalidAuthorization: true })
  const events = []
  await assert.rejects(client.issue({ dnsNames: ['service.example.test'] }, certificateKey, { 'http-01': solver(events) }), /ACME_RESOURCE_INVALID/)
  assert.equal(events[0].cleaned, true)
})

test('ACME rejects unsupported challenges before provisioning', async (t) => {
  const { client, certificateKey } = await clientFor(t, {}, { challengeType: 'tls-alpn-01' })
  await assert.rejects(client.issue({ dnsNames: ['service.example.test'] }, certificateKey, {}), /ACME_NO_SUPPORTED_CHALLENGE/)
})

test('ACME enforces HTTPS and same-origin directory resources', async (t) => {
  const accountKey = provider.generate('ecdsa-p256-sha256')
  assert.throws(() => new AcmeClient({ directoryUrl: 'http://ca.example.test/directory', accountKey }), /ACME_HTTPS_REQUIRED/)
  const { fixture } = await (async () => {
    const server = await fakeAcme(t, accountKey, { crossOrigin: true })
    return { fixture: server }
  })()
  const client = new AcmeClient({ directoryUrl: `${fixture.base}/directory`, accountKey, allowLoopbackHttp: true })
  await assert.rejects(client.loadDirectory(), /ACME_CROSS_ORIGIN_RESOURCE_REJECTED/)
})

test('ACME requires explicit experimental opt-in for PQC CSRs', async (t) => {
  const { client, fixture } = await clientFor(t)
  const pqcKey = provider.generate('ml-dsa-44')
  await assert.rejects(client.issue({ dnsNames: ['service.example.test'] }, pqcKey, { 'http-01': solver() }), /PQC_ACME_REQUIRES_EXPLICIT_EXPERIMENTAL_OPT_IN/)
  const result = await client.issue({ dnsNames: ['service.example.test'] }, pqcKey, { 'http-01': solver() }, true)
  assert.ok(result.certificatePem.includes('BEGIN CERTIFICATE'))
  assert.equal(fixture.state.finalizeRequests, 1)
})

test('Retry-After accepts seconds and HTTP dates with a hard 30-second cap', () => {
  const now = Date.parse('2026-12-30T12:00:00Z')
  assert.equal(retryAfterDelayMs('2', 1000, now), 2000)
  assert.equal(retryAfterDelayMs('999', 1000, now), 30_000)
  assert.equal(retryAfterDelayMs('2026-12-30T12:00:03Z', 1000, now), 3000)
  assert.equal(retryAfterDelayMs('invalid', 25, now), 25)
  assert.equal(retryAfterDelayMs(null, 50_000, now), 30_000)
})
