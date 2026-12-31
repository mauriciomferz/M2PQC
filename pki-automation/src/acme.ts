import { createHash, sign, type KeyObject } from 'node:crypto'
import { isIP } from 'node:net'
import { allPem } from './der.js'
import { children, decodeInteger, exactNode, integerContent } from './der.js'
import { createCsr } from './csr.js'
import { certificatePem, parseCertificate, type CertificateSubject } from './x509.js'
import type { SigningKey } from './provider.js'

export interface AcmeChallenge {
  type: string
  url: string
  token: string
  status: string
  identifier: { type: string; value: string }
  keyAuthorization: string
  dns01Value?: string
}

export interface ChallengeSolver {
  provision(challenge: AcmeChallenge): Promise<(() => Promise<void> | void) | void>
}

export interface AcmeClientOptions {
  directoryUrl: string
  accountKey: SigningKey
  fetchImpl?: typeof fetch
  allowLoopbackHttp?: boolean
  timeoutMs?: number
  maxResponseBytes?: number
  maxPolls?: number
  defaultPollMs?: number
}

export interface AcmeOrderResult { certificatePem: string; orderUrl: string; accountUrl: string }

interface Directory { newNonce: string; newAccount: string; newOrder: string }

interface AcmeProblemShape { type?: string; detail?: string }

export class AcmeError extends Error {
  constructor(readonly status: number, readonly problemType: string, detail: string, readonly retryAfter?: string) {
    super(`ACME_${status}_${problemType}: ${detail}`)
    this.name = 'AcmeError'
  }
}

const b64url = (value: Buffer | string) => Buffer.from(value).toString('base64url')

function assertAccountKey(key: SigningKey): 'ES256' | 'EdDSA' | 'RS256' {
  if (key.algorithm === 'ecdsa-p256-sha256') return 'ES256'
  if (key.algorithm === 'ed25519') return 'EdDSA'
  if (key.algorithm === 'rsa-sha256') {
    if ((key.publicKey.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) throw new Error('ACME_RSA_KEY_TOO_SMALL')
    return 'RS256'
  }
  throw new Error('ACME_ACCOUNT_ALGORITHM_UNSUPPORTED')
}

function rawEcdsaSignature(signature: Buffer): Buffer {
  const nodes = children(exactNode(signature, 0x30))
  if (nodes.length !== 2) throw new Error('ECDSA_SIGNATURE_INVALID')
  const values = nodes.map((node) => {
    let raw = integerContent(decodeInteger(node))
    if (raw[0] === 0) raw = raw.subarray(1)
    if (raw.length > 32) throw new Error('ECDSA_SIGNATURE_INVALID')
    return Buffer.concat([Buffer.alloc(32 - raw.length), raw])
  })
  return Buffer.concat(values)
}

export function retryAfterDelayMs(value: string | null, fallbackMs: number, now = Date.now()): number {
  const fallback = Math.max(0, Math.min(fallbackMs, 30_000))
  if (!value) return fallback
  let delay: number
  if (/^\d+$/.test(value)) delay = Number(value) * 1000
  else {
    const target = Date.parse(value)
    if (!Number.isFinite(target)) return fallback
    delay = target - now
  }
  if (!Number.isFinite(delay) || delay < 0) return fallback
  return Math.min(delay, 30_000)
}

export class AcmeClient {
  private readonly fetchImpl: typeof fetch
  private directory?: Directory
  private accountUrl?: string
  private nonce?: string
  private readonly origin: URL

  constructor(private readonly options: AcmeClientOptions) {
    this.fetchImpl = options.fetchImpl ?? fetch
    this.origin = new URL(options.directoryUrl)
    this.validateUrl(this.origin)
    assertAccountKey(options.accountKey)
  }

  private validateUrl(url: URL): void {
    const loopback = ['localhost', '127.0.0.1', '::1'].includes(url.hostname.replace(/^\[|\]$/g, ''))
    if (url.protocol !== 'https:' && !(this.options.allowLoopbackHttp && loopback && url.protocol === 'http:')) throw new Error('ACME_HTTPS_REQUIRED')
    if (url.username || url.password) throw new Error('ACME_URL_CREDENTIALS_NOT_ALLOWED')
  }

  private resourceUrl(value: string): string {
    const url = new URL(value)
    this.validateUrl(url)
    if (url.origin !== this.origin.origin) throw new Error('ACME_CROSS_ORIGIN_RESOURCE_REJECTED')
    return url.toString()
  }

  private async request(url: string, init: RequestInit = {}): Promise<{ response: Response; body: Buffer }> {
    const target = this.resourceUrl(url)
    const response = await this.fetchImpl(target, {
      ...init, redirect: 'error', signal: AbortSignal.timeout(this.options.timeoutMs ?? 10_000),
      headers: { 'user-agent': 'm2pqc-pki-automation/0.1', accept: 'application/json, application/pem-certificate-chain', ...init.headers },
    })
    const length = Number(response.headers.get('content-length') ?? 0)
    const maximum = this.options.maxResponseBytes ?? 2 * 1024 * 1024
    if (length > maximum) throw new Error('ACME_RESPONSE_TOO_LARGE')
    const body = Buffer.from(await response.arrayBuffer())
    if (body.length > maximum) throw new Error('ACME_RESPONSE_TOO_LARGE')
    const nonce = response.headers.get('replay-nonce')
    if (nonce && /^[A-Za-z0-9_-]+$/.test(nonce)) this.nonce = nonce
    return { response, body }
  }

  private json<T>(body: Buffer): T {
    try { return JSON.parse(body.toString('utf8')) as T } catch { throw new Error('ACME_JSON_INVALID') }
  }

  async loadDirectory(): Promise<Directory> {
    const { response, body } = await this.request(this.options.directoryUrl)
    if (!response.ok) throw new AcmeError(response.status, 'directory', body.toString('utf8').slice(0, 256))
    const directory = this.json<Partial<Directory>>(body)
    if (!directory.newNonce || !directory.newAccount || !directory.newOrder) throw new Error('ACME_DIRECTORY_INCOMPLETE')
    this.directory = {
      newNonce: this.resourceUrl(directory.newNonce), newAccount: this.resourceUrl(directory.newAccount), newOrder: this.resourceUrl(directory.newOrder),
    }
    return this.directory
  }

  private async freshNonce(): Promise<string> {
    if (this.nonce) {
      const value = this.nonce
      this.nonce = undefined
      return value
    }
    const directory = this.directory ?? await this.loadDirectory()
    const { response } = await this.request(directory.newNonce, { method: 'HEAD' })
    if (!response.ok || !this.nonce) throw new Error('ACME_NONCE_UNAVAILABLE')
    const value = this.nonce
    this.nonce = undefined
    return value
  }

  private async jws(url: string, payload: unknown, useJwk: boolean, nonce: string): Promise<string> {
    const alg = assertAccountKey(this.options.accountKey)
    const protectedHeader: Record<string, unknown> = { alg, nonce, url }
    if (useJwk) protectedHeader.jwk = this.options.accountKey.publicKey.export({ format: 'jwk' })
    else {
      if (!this.accountUrl) throw new Error('ACME_ACCOUNT_NOT_INITIALIZED')
      protectedHeader.kid = this.accountUrl
    }
    const protectedPart = b64url(JSON.stringify(protectedHeader))
    const payloadPart = payload === undefined ? '' : b64url(JSON.stringify(payload))
    const input = Buffer.from(`${protectedPart}.${payloadPart}`, 'ascii')
    let signature: Buffer
    if (alg === 'ES256') signature = rawEcdsaSignature(sign('sha256', input, this.options.accountKey.privateKey))
    else signature = sign(alg === 'RS256' ? 'sha256' : null, input, this.options.accountKey.privateKey)
    return JSON.stringify({ protected: protectedPart, payload: payloadPart, signature: b64url(signature) })
  }

  private async post(url: string, payload: unknown, useJwk = false): Promise<{ response: Response; body: Buffer }> {
    let currentUrl = this.resourceUrl(url)
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const nonce = await this.freshNonce()
      const result = await this.request(currentUrl, {
        method: 'POST', headers: { 'content-type': 'application/jose+json' }, body: await this.jws(currentUrl, payload, useJwk, nonce),
      })
      if (result.response.ok) return result
      const problem = this.json<AcmeProblemShape>(result.body)
      if (problem.type === 'urn:ietf:params:acme:error:badNonce' && attempt < 2 && result.response.headers.get('replay-nonce')) continue
      throw new AcmeError(result.response.status, problem.type ?? 'unknown', problem.detail ?? 'Request failed', result.response.headers.get('retry-after') ?? undefined)
    }
    throw new Error('ACME_BAD_NONCE_RETRY_EXHAUSTED')
  }

  async createAccount(contacts: string[] = [], termsOfServiceAgreed = true): Promise<string> {
    const directory = this.directory ?? await this.loadDirectory()
    if (contacts.some((contact) => !/^mailto:[^\s@]+@[^\s@]+$/.test(contact))) throw new Error('ACME_CONTACT_INVALID')
    const { response, body } = await this.post(directory.newAccount, { termsOfServiceAgreed, contact: contacts }, true)
    const location = response.headers.get('location')
    if (!location) throw new Error('ACME_ACCOUNT_LOCATION_MISSING')
    this.accountUrl = this.resourceUrl(location)
    const account = this.json<{ status?: string }>(body)
    if (account.status !== 'valid') throw new Error('ACME_ACCOUNT_NOT_VALID')
    return this.accountUrl
  }

  useAccount(accountUrl: string): void { this.accountUrl = this.resourceUrl(accountUrl) }

  private async poll<T extends { status?: string; error?: AcmeProblemShape }>(url: string, validStatuses: string[]): Promise<T> {
    const maximum = this.options.maxPolls ?? 30
    for (let count = 0; count < maximum; count += 1) {
      const { response, body } = await this.post(url, undefined)
      const value = this.json<T>(body)
      if (value.status && validStatuses.includes(value.status)) return value
      if (value.status === 'invalid') throw new Error(`ACME_RESOURCE_INVALID: ${value.error?.detail ?? value.error?.type ?? 'unspecified'}`)
      if (!['pending', 'processing', 'ready'].includes(value.status ?? '')) throw new Error('ACME_RESOURCE_STATUS_UNEXPECTED')
      const delay = retryAfterDelayMs(response.headers.get('retry-after'), this.options.defaultPollMs ?? 1000)
      await new Promise((resolve) => setTimeout(resolve, delay))
    }
    throw new Error('ACME_POLL_LIMIT_EXCEEDED')
  }

  async issue(subject: CertificateSubject, certificateKey: SigningKey, solvers: Record<string, ChallengeSolver>, allowExperimentalPqc = false): Promise<AcmeOrderResult> {
    if (!this.accountUrl) throw new Error('ACME_ACCOUNT_NOT_INITIALIZED')
    const directory = this.directory ?? await this.loadDirectory()
    const dnsNames = [...new Set(subject.dnsNames ?? [])]
    if (!dnsNames.length) throw new Error('ACME_DNS_IDENTIFIERS_REQUIRED')
    const csr = createCsr(certificateKey, subject, { allowExperimentalPqc })
    const { response, body } = await this.post(directory.newOrder, { identifiers: dnsNames.map((value) => ({ type: 'dns', value })) })
    const orderUrl = response.headers.get('location')
    if (!orderUrl) throw new Error('ACME_ORDER_LOCATION_MISSING')
    let order = this.json<{ status: string; authorizations?: string[]; finalize?: string; certificate?: string }>(body)
    for (const authorizationUrl of order.authorizations ?? []) {
      const authorizationResult = await this.post(authorizationUrl, undefined)
      const authorization = this.json<{ status: string; identifier: { type: string; value: string }; challenges: Array<{ type: string; url: string; token: string; status: string }> }>(authorizationResult.body)
      if (authorization.status === 'valid') continue
      const selected = authorization.challenges.find((challenge) => solvers[challenge.type])
      if (!selected) throw new Error('ACME_NO_SUPPORTED_CHALLENGE')
      const jwk = this.options.accountKey.publicKey.export({ format: 'jwk' }) as Record<string, string>
      const canonical = Object.fromEntries(Object.keys(jwk).sort().filter((key) => ['crv', 'e', 'kty', 'n', 'x', 'y'].includes(key)).map((key) => [key, jwk[key]]))
      const keyAuthorization = `${selected.token}.${b64url(createHash('sha256').update(JSON.stringify(canonical)).digest())}`
      const challenge: AcmeChallenge = { ...selected, identifier: authorization.identifier, keyAuthorization }
      if (selected.type === 'dns-01') challenge.dns01Value = b64url(createHash('sha256').update(keyAuthorization).digest())
      const cleanup = await solvers[selected.type].provision(challenge)
      try {
        await this.post(selected.url, {})
        await this.poll(authorizationUrl, ['valid'])
      } finally {
        await cleanup?.()
      }
    }
    order = await this.poll(orderUrl, ['ready', 'valid'])
    if (order.status === 'ready') {
      if (!order.finalize) throw new Error('ACME_FINALIZE_URL_MISSING')
      await this.post(order.finalize, { csr: b64url(csr) })
      order = await this.poll(orderUrl, ['valid'])
    }
    if (!order.certificate) throw new Error('ACME_CERTIFICATE_URL_MISSING')
    const certificate = await this.post(order.certificate, undefined)
    const text = certificate.body.toString('utf8')
    const certificates = allPem(text, 'CERTIFICATE')
    if (!certificates.length) throw new Error('ACME_CERTIFICATE_CHAIN_INVALID')
    const normalized = certificates.map((der) => {
      try { return certificatePem(parseCertificate(der)) } catch { throw new Error('ACME_CERTIFICATE_CHAIN_INVALID') }
    }).join('')
    return { certificatePem: normalized, orderUrl: this.resourceUrl(orderUrl), accountUrl: this.accountUrl }
  }
}
