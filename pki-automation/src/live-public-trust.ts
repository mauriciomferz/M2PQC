import { connect, type DetailedPeerCertificate } from 'node:tls'
import { isIP } from 'node:net'
import { lintChain, type ChainLintResult } from './public-trust.js'
import { parseCertificate } from './x509.js'

export interface LivePublicTrustResult {
  target: string
  hostname: string
  port: number
  nativePathValidated: true
  protocol: string | null
  cipher: string | undefined
  certificates: number
  lint: ChainLintResult
  ctCryptographicVerification: 'not-implemented'
}

function endpoint(target: string): { url: URL; port: number } {
  const url = new URL(target.includes('://') ? target : `https://${target}`)
  if (url.protocol !== 'https:' || url.username || url.password) throw new Error('PUBLIC_TRUST_HTTPS_TARGET_REQUIRED')
  const port = url.port ? Number(url.port) : 443
  if (!url.hostname || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error('PUBLIC_TRUST_TARGET_INVALID')
  return { url, port }
}

function certificateChain(leaf: DetailedPeerCertificate, maximumCertificates: number, maximumBytes: number): Buffer[] {
  const result: Buffer[] = []
  const seen = new Set<string>()
  let current: DetailedPeerCertificate | undefined = leaf
  let bytes = 0
  while (current) {
    if (!Buffer.isBuffer(current.raw) || !current.raw.length) throw new Error('PUBLIC_TRUST_CERTIFICATE_DER_MISSING')
    const id = current.raw.toString('base64')
    if (seen.has(id)) break
    seen.add(id)
    bytes += current.raw.length
    if (bytes > maximumBytes) throw new Error('PUBLIC_TRUST_CHAIN_TOO_LARGE')
    result.push(current.raw)
    if (result.length >= maximumCertificates) break
    current = current.issuerCertificate
  }
  if (!result.length) throw new Error('PUBLIC_TRUST_EMPTY_CHAIN')
  return result
}

/** Explicit live operation. Native TLS validation is mandatory and cannot be disabled. */
export async function qualifyPublicEndpoint(
  target: string,
  options: { timeoutMs?: number; maximumCertificates?: number; maximumChainBytes?: number } = {},
): Promise<LivePublicTrustResult> {
  const { url, port } = endpoint(target)
  const hostname = url.hostname.replace(/^\[|\]$/g, '')
  const timeoutMs = Math.max(1, Math.min(options.timeoutMs ?? 10_000, 30_000))
  return new Promise<LivePublicTrustResult>((resolve, reject) => {
    let settled = false
    const fail = (error: Error) => {
      if (settled) return
      settled = true
      reject(new Error(`PUBLIC_TRUST_LIVE_VALIDATION_FAILED: ${error.message}`, { cause: error }))
    }
    const socket = connect({
      host: hostname, port, servername: isIP(hostname) ? undefined : hostname,
      rejectUnauthorized: true, minVersion: 'TLSv1.2', ALPNProtocols: ['http/1.1'],
    })
    socket.setTimeout(timeoutMs, () => {
      socket.destroy()
      fail(new Error('PUBLIC_TRUST_TIMEOUT'))
    })
    socket.once('error', fail)
    socket.once('secureConnect', () => {
      try {
        if (!socket.authorized) throw new Error(String(socket.authorizationError))
        const maximumCertificates = Math.max(1, Math.min(options.maximumCertificates ?? 8, 16))
        const maximumBytes = Math.max(16_384, Math.min(options.maximumChainBytes ?? 512 * 1024, 1024 * 1024))
        const certificates = certificateChain(socket.getPeerCertificate(true), maximumCertificates, maximumBytes)
          .map((der) => parseCertificate(der))
        const lint = lintChain(certificates, [], {
          hostname, publicTrust: true, nativePathValidated: true,
        })
        const result: LivePublicTrustResult = {
          target: url.origin, hostname, port, nativePathValidated: true,
          protocol: socket.getProtocol(), cipher: socket.getCipher().name,
          certificates: certificates.length, lint, ctCryptographicVerification: 'not-implemented',
        }
        settled = true
        socket.end()
        resolve(result)
      } catch (error) {
        fail(error instanceof Error ? error : new Error(String(error)))
        socket.destroy()
      }
    })
  })
}
