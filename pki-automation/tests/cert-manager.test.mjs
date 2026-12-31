import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { validateCertManagerYaml } from '../dist/cert-manager.js'

const classical = readFileSync(new URL('../profiles/cert-manager/classical-acme.yaml', import.meta.url), 'utf8')
const mldsa = readFileSync(new URL('../profiles/cert-manager/mldsa-private-ca.yaml', import.meta.url), 'utf8')

test('classical ACME cert-manager profile passes local structural validation', () => {
  const result = validateCertManagerYaml(classical)
  assert.equal(result.result, 'PASS')
  assert.equal(result.resources.length, 2)
  assert.equal(result.pqcResources, 0)
  assert.equal(result.liveQualification, 'UNQUALIFIED')
})

test('ML-DSA private-CA cert-manager profile passes with explicit trust boundaries', () => {
  const result = validateCertManagerYaml(mldsa)
  assert.equal(result.result, 'PASS')
  assert.equal(result.resources.length, 4)
  assert.equal(result.pqcResources, 2)
  assert.match(result.requirements.join(' '), /v1\.22/)
  assert.match(result.requirements.join(' '), /controller and webhook/)
})

test('cert-manager validation rejects invalid ML-DSA sizes', () => {
  assert.throws(() => validateCertManagerYaml(mldsa.replace('size: 65', 'size: 32')), /CERT_MANAGER_MLDSA_SIZE_INVALID/)
})

test('cert-manager validation rejects ML-DSA with ACME issuance', () => {
  const changed = classical.replace('algorithm: ECDSA', 'algorithm: MLDSA').replace('size: 256', 'size: 65')
  assert.throws(() => validateCertManagerYaml(changed), /CERT_MANAGER_MLDSA_ISSUER_UNSUPPORTED/)
})

test('cert-manager validation rejects forbidden PQC key usages', () => {
  assert.throws(() => validateCertManagerYaml(mldsa.replace('cert sign', 'key encipherment')), /CERT_MANAGER_PQC_KEY_USAGE_FORBIDDEN/)
})

test('cert-manager validation does not invent SLH-DSA support', () => {
  assert.throws(() => validateCertManagerYaml(mldsa.replaceAll('MLDSA', 'SLHDSA')), /CERT_MANAGER_PQC_ALGORITHM_UNSUPPORTED/)
})

test('cert-manager validation rejects duplicate SANs and missing namespaces', () => {
  assert.throws(() => validateCertManagerYaml(mldsa.replace('    - service.private.example\n  usages:', '    - service.private.example\n    - service.private.example\n  usages:')), /CERT_MANAGER_DUPLICATE_SAN/)
  assert.throws(() => validateCertManagerYaml(classical.replace('  namespace: pki-example\n', '')), /CERT_MANAGER_NAMESPACE_REQUIRED/)
})

test('cert-manager validation rejects inline credentials and unsafe renewal windows', () => {
  assert.throws(() => validateCertManagerYaml(classical.replace('apiTokenSecretRef:', 'apiToken:')), /CERT_MANAGER_INLINE_CREDENTIAL_FORBIDDEN/)
  assert.throws(() => validateCertManagerYaml(mldsa.replace('  renewBefore: 360h\n  privateKey:', '  renewBefore: 2160h\n  privateKey:')), /CERT_MANAGER_RENEWAL_WINDOW_INVALID/)
})
