import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { after, before, test } from 'node:test'
import { scanProject, validateCbom } from '../dist/index.js'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const target = path.join(root, 'synthetic-app')
const output = path.join(root, '.test-output')
const initialOut = path.join(output, 'initial')
const baselinePath = path.join(output, 'baseline.json')
const comparisonOut = path.join(output, 'comparison')
let initial
let comparison

function artifactText(directory) {
  return ['report.json', 'cbom.json', 'findings.sarif', 'remediation.md']
    .map((name) => fs.readFileSync(path.join(directory, name), 'utf8'))
    .join('\n')
}

before(async () => {
  fs.rmSync(output, { recursive: true, force: true })
  initial = await scanProject({
    target,
    outDir: initialOut,
    demo: true,
    overrides: {
      service: undefined,
      owner: undefined,
      environment: undefined,
      criticality: undefined,
      dataLifetimeYears: undefined,
    },
  })

  const baseline = structuredClone(initial.report)
  const removed = baseline.findings.find((finding) => finding.ruleId === 'M2-JWT-RSA-001')
  baseline.findings = baseline.findings.filter((finding) => finding.id !== removed.id)
  const resolved = structuredClone(baseline.findings[0])
  resolved.id = 'm2-deliberately-removed-baseline-item'
  resolved.file = 'src/removed.ts'
  resolved.line = 1
  resolved.column = 1
  resolved.evidence = '[REDACTED]'
  baseline.findings.push(resolved)
  fs.writeFileSync(baselinePath, `${JSON.stringify(baseline, null, 2)}\n`, { mode: 0o600 })

  comparison = await scanProject({ target, outDir: comparisonOut, demo: true, baselinePath })
})

after(() => {
  fs.rmSync(output, { recursive: true, force: true })
})

test('finds generic credentials and redacts every export', () => {
  const generic = initial.report.findings.filter((finding) => finding.ruleId === 'M2-SECRET-001')
  assert.equal(generic.length, 2)
  assert.deepEqual(generic.map((finding) => finding.file).sort(), ['config/nonprod.env', 'src/auth.ts'])
  assert.equal(initial.report.assurance.redactionVerified, true)

  const sourceSecrets = [
    fs.readFileSync(path.join(target, 'src/auth.ts'), 'utf8').match(/serviceApiKey\s*=\s*['"]([^'"]+)['"]/)?.[1],
    fs.readFileSync(path.join(target, 'config/nonprod.env'), 'utf8').match(/PAYMENT_API_KEY=([^\s]+)/)?.[1],
  ]
  assert.ok(sourceSecrets.every((secret) => secret && secret.length >= 16))
  const exports = artifactText(initialOut)
  for (const secret of sourceSecrets) assert.equal(exports.includes(secret), false)
  assert.equal(exports.includes('AKIA'), false)
  assert.match(exports, /\[REDACTED\]/)
  for (const name of ['report.json', 'cbom.json', 'findings.sarif', 'remediation.md']) {
    assert.equal(fs.statSync(path.join(initialOut, name)).mode & 0o777, 0o600)
  }
})

test('passes official CycloneDX validation without live schema dependencies', () => {
  assert.equal(initial.report.assurance.cbomValid, true)
  assert.deepEqual(initial.report.assurance.validationErrors, [])
  assert.deepEqual(validateCbom(initial.cbom), { valid: true, errors: [] })
  const credentials = initial.cbom.components.filter((component) => component['bom-ref']?.startsWith('m2pqc:m2-') && component.cryptoProperties?.relatedCryptoMaterialProperties?.type === 'credential')
  assert.equal(credentials.length, 2)
  assert.ok(credentials.every((component) => component.cryptoProperties.relatedCryptoMaterialProperties.state === 'compromised'))
  assert.equal(JSON.stringify(initial.cbom).includes('"value":"ghp_'), false)
})

test('classifies JWT, ECB, PQC transport, and resolved dependencies', () => {
  const rules = new Set(initial.report.findings.map((finding) => finding.ruleId))
  for (const rule of ['M2-JWT-RSA-001', 'M2-AES-ECB-001', 'M2-PQC-TRANSPORT-001', 'M2-DEPENDENCY-001']) {
    assert.ok(rules.has(rule), `Missing ${rule}`)
  }
  const jwt = initial.report.findings.find((finding) => finding.ruleId === 'M2-JWT-RSA-001')
  assert.equal(jwt.primitive, 'signature')
  assert.equal(jwt.quantumRisk, 'VULNERABLE')
  assert.equal(jwt.purpose, 'authentication')
  const nobleCurves = initial.report.findings.find((finding) => finding.title === 'Resolved cryptographic dependency: @noble/curves')
  assert.ok(nobleCurves)
  assert.equal(nobleCurves.dependencyVersion, '2.5.2')
  assert.equal(nobleCurves.file, 'package-lock.json')
})

test('applies top-level and path-specific ownership and criticality', () => {
  assert.equal(initial.report.context.service, 'payments-demo')
  assert.equal(initial.report.context.owner, 'identity-team@example.test')
  assert.equal(initial.report.context.criticality, 'high')
  const production = initial.report.findings.find((finding) => finding.file === 'src/auth.ts')
  assert.equal(production.environment, 'production')
  assert.equal(production.owner, 'platform-security@example.test')
  assert.equal(production.criticality, 'critical')
  const nonprod = initial.report.findings.find((finding) => finding.file === 'config/nonprod.env')
  assert.equal(nonprod.environment, 'nonprod')
  assert.equal(nonprod.criticality, 'high')
})

test('compares baselines with stable new, existing, and resolved states', () => {
  assert.equal(comparison.report.summary.totalFindings, initial.report.summary.totalFindings)
  assert.equal(comparison.report.summary.newFindings, 1)
  assert.equal(comparison.report.summary.resolvedFindings, 1)
  assert.equal(comparison.report.findings.filter((finding) => finding.status === 'existing').length, initial.report.findings.length - 1)
  const added = comparison.report.findings.find((finding) => finding.status === 'new')
  assert.equal(added.ruleId, 'M2-JWT-RSA-001')
  assert.equal(comparison.report.resolved[0].id, 'm2-deliberately-removed-baseline-item')
  assert.equal(comparison.report.resolved[0].file, 'src/removed.ts')
})

test('emits SARIF rules and source locations for every finding', () => {
  const run = initial.sarif.runs[0]
  assert.equal(initial.sarif.version, '2.1.0')
  assert.equal(run.results.length, initial.report.findings.length)
  assert.equal(run.tool.driver.rules.length, new Set(initial.report.findings.map((finding) => finding.ruleId)).size)
  for (const result of run.results) {
    const physical = result.locations[0].physicalLocation
    assert.ok(physical.artifactLocation.uri)
    assert.ok(physical.region.startLine >= 1)
    assert.ok(physical.region.startColumn >= 1)
    assert.ok(physical.region.snippet.text.length <= 320)
    assert.equal(path.isAbsolute(decodeURI(physical.artifactLocation.uri)), false)
  }
})
