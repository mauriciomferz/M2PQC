import { once } from 'node:events'
import { OpenSslProvider } from '../dist/provider.js'
import { issueCertificate } from '../dist/x509.js'
import { algorithmIdentifier, parseCertificate } from '../dist/x509.js'
import { algorithmForId } from '../dist/algorithms.js'
import { bitString, children, der, exactNode, sequence } from '../dist/der.js'

export const provider = new OpenSslProvider()
export const testNow = new Date('2026-12-30T12:00:00Z')
export const validity = {
  notBefore: new Date('2026-12-29T00:00:00Z'),
  notAfter: new Date('2027-12-29T00:00:00Z'),
}

export function makeChain(algorithm = 'ecdsa-p256-sha256', leafOptions = {}) {
  const rootKey = provider.generate(algorithm)
  const leafKey = provider.generate(algorithm)
  const root = issueCertificate({
    subject: { commonName: `M2PQC ${algorithm} test root`, organization: 'M2PQC test only' },
    publicKey: rootKey.publicKey, issuerKey: rootKey, ...validity, isCa: true, pathLength: 1, serial: 2001n,
  }, provider)
  const leaf = issueCertificate({
    subject: { commonName: 'service.example.test', dnsNames: ['service.example.test'], ipAddresses: ['127.0.0.1'] },
    publicKey: leafKey.publicKey, issuerKey: rootKey, issuerCertificate: root, ...validity,
    ocspUrl: 'http://ocsp.example.test/', caIssuersUrl: 'http://ca.example.test/root.der', serial: 2002n,
    ...leafOptions,
  }, provider)
  return { rootKey, leafKey, root, leaf }
}

export function rewriteCertificate(certificate, issuerKey, transform) {
  const root = exactNode(certificate.der)
  const [tbs] = children(root)
  const tbsItems = children(tbs)
  const extensions = tbsItems.at(-1)
  const extensionList = exactNode(extensions.content, 0x30)
  const changed = transform(children(extensionList))
  tbsItems[tbsItems.length - 1] = { ...extensions, raw: der(0xa3, sequence(...changed.map((entry) => entry.raw ?? entry))) }
  const modifiedTbs = sequence(...tbsItems.map((item) => item.raw))
  const signature = provider.sign(issuerKey.algorithm, issuerKey.privateKey, modifiedTbs)
  return parseCertificate(sequence(modifiedTbs, algorithmIdentifier(algorithmForId(issuerKey.algorithm)), bitString(signature)))
}

export async function listen(server) {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  return `http://127.0.0.1:${address.port}`
}

export async function close(server) {
  if (!server.listening) return
  server.close()
  await once(server, 'close')
}
