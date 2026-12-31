import { parseAllDocuments } from 'yaml'
import { isIP } from 'node:net'

export interface CertManagerValidationResult {
  result: 'PASS'
  scope: 'local-yaml-structure-only'
  resources: Array<{ kind: string; name: string; namespace?: string }>
  pqcResources: number
  requirements: string[]
  liveQualification: 'UNQUALIFIED'
}

type ObjectValue = Record<string, unknown>

function object(value: unknown, code: string): ObjectValue {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(code)
  return value as ObjectValue
}

function text(value: unknown, code: string): string {
  if (typeof value !== 'string' || !value.length) throw new Error(code)
  return value
}

function names(value: unknown, field: string): string[] {
  if (value === undefined) return []
  if (!Array.isArray(value)) throw new Error('CERT_MANAGER_SAN_LIST_INVALID')
  return value.map((entry) => {
    const name = text(entry, 'CERT_MANAGER_SAN_INVALID')
    if (field === 'ipAddresses' && !isIP(name)) throw new Error('CERT_MANAGER_IP_SAN_INVALID')
    if (field === 'uris') {
      const url = new URL(name)
      if (!['https:', 'http:', 'spiffe:'].includes(url.protocol)) throw new Error('CERT_MANAGER_URI_SAN_INVALID')
    }
    return name
  })
}

function durationHours(value: unknown, code: string): number {
  const match = /^(\d+(?:\.\d+)?)h$/.exec(text(value, code))
  if (!match || Number(match[1]) <= 0) throw new Error(code)
  return Number(match[1])
}

function validateNoInlineCredentials(value: unknown): void {
  if (Array.isArray(value)) {
    value.forEach(validateNoInlineCredentials)
    return
  }
  if (!value || typeof value !== 'object') return
  for (const [key, child] of Object.entries(value)) {
    if (['apiToken', 'password', 'secretAccessKey', 'accessKeySecret'].includes(key)) throw new Error('CERT_MANAGER_INLINE_CREDENTIAL_FORBIDDEN')
    validateNoInlineCredentials(child)
  }
}

function validatePrivateKey(spec: ObjectValue, issuerKind: string, annotations: ObjectValue): boolean {
  const privateKey = object(spec.privateKey, 'CERT_MANAGER_PRIVATE_KEY_REQUIRED')
  const algorithm = text(privateKey.algorithm, 'CERT_MANAGER_ALGORITHM_REQUIRED').toUpperCase()
  if (privateKey.rotationPolicy !== 'Always') throw new Error('CERT_MANAGER_KEY_ROTATION_ALWAYS_REQUIRED')
  if (algorithm === 'MLDSA') {
    if (![44, 65, 87].includes(Number(privateKey.size))) throw new Error('CERT_MANAGER_MLDSA_SIZE_INVALID')
    if (!['SelfSigned', 'CA'].includes(issuerKind)) throw new Error('CERT_MANAGER_MLDSA_ISSUER_UNSUPPORTED')
    if (annotations['m2pqc.io/trust-domain'] !== 'private-experimental' || annotations['m2pqc.io/public-trust'] !== 'unsupported') {
      throw new Error('CERT_MANAGER_MLDSA_PRIVATE_TRUST_ANNOTATION_REQUIRED')
    }
    const usages = Array.isArray(spec.usages) ? spec.usages : []
    const allowed = new Set(['digital signature', 'cert sign', 'crl sign', 'server auth', 'client auth', 'ocsp signing'])
    if (!usages.includes('digital signature') || usages.some((usage) => typeof usage !== 'string' || !allowed.has(usage))) {
      throw new Error('CERT_MANAGER_PQC_KEY_USAGE_FORBIDDEN')
    }
    return true
  }
  if (algorithm.includes('DSA') && algorithm !== 'ECDSA') throw new Error('CERT_MANAGER_PQC_ALGORITHM_UNSUPPORTED')
  if (algorithm === 'ECDSA' && ![256, 384, 521].includes(Number(privateKey.size))) throw new Error('CERT_MANAGER_ECDSA_SIZE_INVALID')
  if (algorithm === 'RSA' && Number(privateKey.size) < 2048) throw new Error('CERT_MANAGER_RSA_SIZE_INVALID')
  if (!['ECDSA', 'RSA', 'ED25519'].includes(algorithm)) throw new Error('CERT_MANAGER_ALGORITHM_UNSUPPORTED')
  return false
}

export function validateCertManagerYaml(input: string): CertManagerValidationResult {
  const documents = parseAllDocuments(input, { prettyErrors: true, strict: true })
  if (!documents.length) throw new Error('CERT_MANAGER_YAML_EMPTY')
  const resources: Array<{ kind: string; name: string; namespace?: string }> = []
  const certificates: Array<{ name: string; selfSigned: boolean; ca: boolean }> = []
  const issuerTypes = new Map<string, string>()
  let pqcResources = 0
  for (const document of documents) {
    if (document.errors.length) throw new Error(`CERT_MANAGER_YAML_INVALID: ${document.errors[0].message}`)
    const resource = object(document.toJS({ maxAliasCount: 20 }), 'CERT_MANAGER_RESOURCE_INVALID')
    if (resource.apiVersion !== 'cert-manager.io/v1') throw new Error('CERT_MANAGER_API_VERSION_UNSUPPORTED')
    const kind = text(resource.kind, 'CERT_MANAGER_KIND_REQUIRED')
    if (!['Issuer', 'ClusterIssuer', 'Certificate'].includes(kind)) throw new Error('CERT_MANAGER_KIND_UNSUPPORTED')
    const metadata = object(resource.metadata, 'CERT_MANAGER_METADATA_REQUIRED')
    const name = text(metadata.name, 'CERT_MANAGER_NAME_REQUIRED')
    if (!/^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?$/.test(name)) throw new Error('CERT_MANAGER_NAME_INVALID')
    const namespace = kind === 'ClusterIssuer' ? undefined : text(metadata.namespace, 'CERT_MANAGER_NAMESPACE_REQUIRED')
    const spec = object(resource.spec, 'CERT_MANAGER_SPEC_REQUIRED')
    const annotations = metadata.annotations ? object(metadata.annotations, 'CERT_MANAGER_ANNOTATIONS_INVALID') : {}
    validateNoInlineCredentials(spec)
    if (kind === 'Certificate') {
      const issuerRef = object(spec.issuerRef, 'CERT_MANAGER_ISSUER_REF_REQUIRED')
      const issuerKind = text(issuerRef.kind, 'CERT_MANAGER_ISSUER_KIND_REQUIRED')
      text(issuerRef.name, 'CERT_MANAGER_ISSUER_NAME_REQUIRED')
      const issuerKey = `${issuerKind}:${issuerRef.name}`
      const referencedType = issuerTypes.get(issuerKey)
      const effectiveIssuerKind = referencedType === 'selfSigned' ? 'SelfSigned' : referencedType === 'ca' ? 'CA' : referencedType === 'acme' ? 'ACME' : issuerKind
      const isPqc = validatePrivateKey(spec, effectiveIssuerKind, annotations)
      if (isPqc) pqcResources++
      if (isPqc && spec.isCA && effectiveIssuerKind !== 'SelfSigned') throw new Error('CERT_MANAGER_MLDSA_ROOT_ISSUER_INVALID')
      if (durationHours(spec.renewBefore ?? '720h', 'CERT_MANAGER_RENEW_BEFORE_INVALID') >= durationHours(spec.duration ?? '2160h', 'CERT_MANAGER_DURATION_INVALID')) {
        throw new Error('CERT_MANAGER_RENEWAL_WINDOW_INVALID')
      }
      const sanFields = ['dnsNames', 'ipAddresses', 'uris', 'emailAddresses'] as const
      const sans = sanFields.flatMap((field) => names(spec[field], field).map((value) => `${field}:${value.toLowerCase()}`))
      if (new Set(sans).size !== sans.length) throw new Error('CERT_MANAGER_DUPLICATE_SAN')
      if (!spec.isCA && !names(spec.dnsNames, 'dnsNames').length && !names(spec.ipAddresses, 'ipAddresses').length && !names(spec.uris, 'uris').length) {
        throw new Error('CERT_MANAGER_LEAF_SAN_REQUIRED')
      }
      certificates.push({ name, selfSigned: isPqc && effectiveIssuerKind === 'SelfSigned', ca: isPqc && effectiveIssuerKind === 'CA' })
    } else {
      const configured = ['acme', 'selfSigned', 'ca'].filter((field) => spec[field] !== undefined)
      if (configured.length !== 1) throw new Error('CERT_MANAGER_ISSUER_EXACTLY_ONE_TYPE_REQUIRED')
      issuerTypes.set(`${kind}:${name}`, configured[0])
      if (spec.acme) {
        const acme = object(spec.acme, 'CERT_MANAGER_ACME_INVALID')
        const server = new URL(text(acme.server, 'CERT_MANAGER_ACME_SERVER_REQUIRED'))
        if (server.protocol !== 'https:') throw new Error('CERT_MANAGER_ACME_HTTPS_REQUIRED')
        object(acme.privateKeySecretRef, 'CERT_MANAGER_ACME_ACCOUNT_KEY_REF_REQUIRED')
        if (!Array.isArray(acme.solvers) || !acme.solvers.length) throw new Error('CERT_MANAGER_ACME_SOLVER_REQUIRED')
      }
    }
    resources.push({ kind, name, ...(namespace ? { namespace } : {}) })
  }
  for (const certificate of certificates) {
    if (certificate.selfSigned && certificate.ca) throw new Error('CERT_MANAGER_MLDSA_CERT_ISSUER_AMBIGUOUS')
  }
  return {
    result: 'PASS', scope: 'local-yaml-structure-only', resources, pqcResources,
    requirements: [
      'Kubernetes admission and server dry-run required',
      'Actual issuance, Secret parsing, renewal, rotation, and rollback required',
      'MLDSA requires cert-manager v1.22+ and MLDSAPrivateKeys on controller and webhook',
      'MLDSA profiles are private trust only; consumer interoperability must be tested separately',
    ],
    liveQualification: 'UNQUALIFIED',
  }
}
