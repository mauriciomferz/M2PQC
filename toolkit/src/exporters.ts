import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { randomUUID } from 'node:crypto'
import { createRequire } from 'node:module'
import type { ValidateFunction } from 'ajv'
import { redactText } from './redaction.js'
import { TOOL_NAME, TOOL_VERSION, type Finding, type ScanReport } from './types.js'

type CbomComponent = Record<string, unknown> & {
  'bom-ref'?: string
  evidence?: { occurrences?: Array<{ location?: string; line?: number; symbol?: string }> }
  properties?: Array<{ name: string; value: string }>
  cryptoProperties?: {
    assetType?: string
    relatedCryptoMaterialProperties?: Record<string, unknown>
    algorithmProperties?: Record<string, unknown>
  }
}

let validator: ValidateFunction | undefined

function schemaPath(name: string): string {
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'schemas', name)
}

export function validateCbom(cbom: Record<string, unknown>): { valid: boolean; errors: string[] } {
  if (!validator) {
    const require = createRequire(import.meta.url)
    const Ajv = require('ajv').default as new (options: Record<string, unknown>) => {
      addFormat: (name: string, format: unknown) => void
      addSchema: (schema: unknown, key: string) => void
      compile: (schema: unknown) => ValidateFunction
    }
    const addFormats = require('ajv-formats').default as (instance: unknown) => void
    const ajv = new Ajv({ allErrors: true, strict: false, validateFormats: true })
    addFormats(ajv)
    ajv.addFormat('iri-reference', true)
    ajv.addFormat('idn-email', true)
    ajv.addSchema(JSON.parse(fs.readFileSync(schemaPath('spdx.schema.json'), 'utf8')), 'spdx.schema.json')
    ajv.addSchema(JSON.parse(fs.readFileSync(schemaPath('jsf-0.82.schema.json'), 'utf8')), 'jsf-0.82.schema.json')
    validator = ajv.compile(JSON.parse(fs.readFileSync(schemaPath('bom-1.6.schema.json'), 'utf8')))
  }
  const compiled = validator
  if (!compiled) throw new Error('CBOM validator could not be initialized.')
  const valid = compiled(cbom) as boolean
  const errors = (compiled.errors ?? []).map((error) => `${error.instancePath || '/'} ${error.message ?? 'invalid'}`)
  return { valid, errors }
}

function findingProperties(finding: Finding): Array<{ name: string; value: string }> {
  return [
    { name: 'm2pqc:finding_id', value: finding.id },
    { name: 'm2pqc:severity', value: finding.severity },
    { name: 'm2pqc:priority', value: String(finding.priority) },
    { name: 'm2pqc:environment', value: finding.environment },
    { name: 'm2pqc:service', value: finding.service },
    { name: 'm2pqc:owner', value: finding.owner },
    { name: 'm2pqc:quantum_risk', value: finding.quantumRisk },
    { name: 'm2pqc:evidence_redacted', value: 'true' },
  ]
}

function supplementalComponent(finding: Finding): CbomComponent | undefined {
  const base: CbomComponent = {
    'bom-ref': `m2pqc:${finding.id}`,
    description: redactText(finding.description),
    properties: findingProperties(finding),
    evidence: { occurrences: [{ location: finding.file, line: finding.line }] },
  }
  if (finding.kind === 'secret') {
    return {
      ...base,
      type: 'cryptographic-asset',
      name: 'Exposed service credential (redacted)',
      scope: finding.environment === 'test' ? 'excluded' : 'required',
      cryptoProperties: {
        assetType: 'related-crypto-material',
        relatedCryptoMaterialProperties: { type: 'credential', state: 'compromised', format: 'redacted' },
      },
    }
  }
  if (finding.kind === 'algorithm' && finding.algorithm) {
    return {
      ...base,
      type: 'cryptographic-asset',
      name: finding.algorithm,
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: finding.primitive ?? 'unknown',
          cryptoFunctions: finding.primitive === 'signature' ? ['sign', 'verify'] : ['encrypt', 'decrypt'],
          ...(finding.quantumRisk === 'VULNERABLE' ? { nistQuantumSecurityLevel: 0 } : {}),
          executionEnvironment: 'software-plain-ram',
        },
      },
    }
  }
  if (finding.kind === 'dependency') {
    const name = finding.title.replace('Resolved cryptographic dependency: ', '')
    const purlName = name.startsWith('@') ? name.replace('@', '%40').replace('/', '%2F') : name
    return {
      ...base,
      type: 'library',
      name,
      version: finding.dependencyVersion ?? 'unknown',
      purl: `pkg:npm/${purlName}@${finding.dependencyVersion ?? 'unknown'}`,
    }
  }
  return undefined
}

export function buildCbom(rawCbom: Record<string, unknown>, report: ScanReport): Record<string, unknown> {
  const cbom = structuredClone(rawCbom) as Record<string, unknown> & {
    components?: CbomComponent[]
    metadata?: Record<string, unknown>
  }
  cbom.$schema = 'http://cyclonedx.org/schema/bom-1.6.schema.json'
  cbom.serialNumber = typeof cbom.serialNumber === 'string' ? cbom.serialNumber : `urn:uuid:${randomUUID()}`
  cbom.version = 1
  cbom.components = Array.isArray(cbom.components) ? cbom.components : []
  cbom.metadata = cbom.metadata && typeof cbom.metadata === 'object' ? cbom.metadata : {}
  cbom.metadata.timestamp = report.scan.completedAt
  cbom.metadata.properties = [
    { name: 'm2pqc:service', value: report.context.service },
    { name: 'm2pqc:owner', value: report.context.owner },
    { name: 'm2pqc:evidence_redacted', value: 'true' },
    { name: 'm2pqc:report_schema', value: report.schemaVersion },
  ]
  const tools = cbom.metadata.tools
  if (Array.isArray(tools)) tools.push({ vendor: 'M2PQC', name: TOOL_NAME, version: TOOL_VERSION })

  for (const component of cbom.components) {
    const occurrence = component.evidence?.occurrences?.[0]
    const finding = report.findings.find((candidate) => candidate.file === occurrence?.location && candidate.line === occurrence.line)
    if (occurrence?.symbol) occurrence.symbol = redactText(occurrence.symbol)
    if (!finding) continue
    component.properties = [...(component.properties ?? []), ...findingProperties(finding)]
    if (finding.kind === 'secret' && component.cryptoProperties?.relatedCryptoMaterialProperties) {
      const material = component.cryptoProperties.relatedCryptoMaterialProperties
      material.state = 'compromised'
      material.format = 'redacted'
      delete material.value
      component.description = 'Exposed cryptographic material. The value is intentionally omitted.'
      if (component.evidence?.occurrences) {
        component.evidence.occurrences = component.evidence.occurrences.map((item) => ({ location: item.location, line: item.line }))
      }
    }
  }

  const existingRefs = new Set(cbom.components.map((component) => component['bom-ref']))
  for (const finding of report.findings.filter((item) => item.source === 'm2pqc')) {
    const component = supplementalComponent(finding)
    if (component && !existingRefs.has(component['bom-ref'])) {
      cbom.components.push(component)
      existingRefs.add(component['bom-ref'])
    }
  }
  return cbom
}

export function buildSarif(report: ScanReport): Record<string, unknown> {
  const rules = new Map<string, Finding>()
  report.findings.forEach((finding) => { if (!rules.has(finding.ruleId)) rules.set(finding.ruleId, finding) })
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: TOOL_NAME,
          version: TOOL_VERSION,
          informationUri: 'https://cyclonedx.org/capabilities/cbom/',
          rules: [...rules.values()].map((finding) => ({
            id: finding.ruleId,
            name: finding.title.replace(/[^A-Za-z0-9]/g, ''),
            shortDescription: { text: finding.title },
            fullDescription: { text: finding.description },
            help: { text: finding.remediation, markdown: `**Action:** ${finding.remediation}` },
            properties: { tags: [...new Set([finding.category, finding.quantumRisk, ...finding.tags])] },
          })),
        },
      },
      results: report.findings.map((finding) => ({
        ruleId: finding.ruleId,
        level: finding.severity === 'critical' || finding.severity === 'high' ? 'error' : finding.severity === 'medium' ? 'warning' : 'note',
        message: { text: `${finding.title}. ${finding.remediation}` },
        rank: finding.priority,
        partialFingerprints: { m2pqcFindingId: finding.id },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: encodeURI(finding.file) },
            region: { startLine: finding.line, startColumn: finding.column, snippet: { text: finding.evidence } },
          },
        }],
        properties: {
          severity: finding.severity,
          priority: finding.priority,
          environment: finding.environment,
          service: finding.service,
          owner: finding.owner,
          quantumRisk: finding.quantumRisk,
          status: finding.status,
          evidenceRedacted: true,
        },
      })),
      invocations: [{ executionSuccessful: true, endTimeUtc: report.scan.completedAt }],
      properties: { redactionVerified: report.assurance.redactionVerified, cbomValid: report.assurance.cbomValid },
    }],
  }
}

function markdownCell(value: string | number): string {
  return String(value).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ')
}

function findingTable(findings: Finding[]): string {
  if (!findings.length) return '_No findings in this lane._\n'
  const rows = findings.slice(0, 50).map((finding) =>
    `| ${finding.severity.toUpperCase()} | ${finding.priority} | ${markdownCell(finding.title)} | ${markdownCell(`${finding.file}:${finding.line}`)} | ${markdownCell(finding.owner)} | ${markdownCell(finding.remediation)} |`,
  )
  const omitted = findings.length > 50 ? `\n_${findings.length - 50} additional findings remain in report.json and findings.sarif._\n` : ''
  return `| Severity | Priority | Finding | Location | Owner | Required action |\n|---|---:|---|---|---|---|\n${rows.join('\n')}\n${omitted}`
}

export function buildRemediation(report: ScanReport): string {
  const active = report.findings
  const containment = active.filter((finding) => finding.kind === 'secret' || (finding.severity === 'critical' && finding.quantumRisk === 'NOT_APPLICABLE'))
  const classical = active.filter((finding) => finding.quantumRisk === 'NOT_APPLICABLE' && finding.kind !== 'secret' && !containment.includes(finding))
  const migration = active.filter((finding) => finding.quantumRisk === 'VULNERABLE' && finding.kind !== 'secret')
  const review = active.filter((finding) => !containment.includes(finding) && !classical.includes(finding) && !migration.includes(finding) && finding.quantumRisk !== 'SAFE')
  const safe = active.filter((finding) => finding.quantumRisk === 'SAFE')

  return `# M2PQC exposure remediation plan

**Service:** ${report.context.service}  
**Default owner:** ${report.context.owner}  
**Scanned:** ${report.scan.completedAt}  
**Evidence handling:** Credential values are redacted and omitted from all artifacts.

## Posture

- ${report.summary.exposedSecrets} exposed credential finding(s)
- ${report.summary.bySeverity.critical} critical and ${report.summary.bySeverity.high} high finding(s)
- ${report.summary.byQuantumRisk.VULNERABLE ?? 0} quantum-vulnerable finding(s)
- ${report.summary.newFindings} new and ${report.summary.resolvedFindings} resolved finding(s) against the supplied baseline
- CycloneDX 1.6 validation: **${report.assurance.cbomValid ? 'passed' : 'failed'}**

## 1. Contain immediately

Rotate exposed credentials before starting a long-term PQC migration. Review usage logs, remove secrets from source and history, and confirm replacement credentials are stored only in the approved secrets manager.

${findingTable(containment)}

## 2. Fix classical cryptographic weaknesses

${findingTable(classical)}

## 3. Plan Trust Now, Forge Later migration

Prioritize long-lived signatures, authentication trust, firmware or release signing, and key establishment. Assign each item to an owner and test relying-party interoperability before cutover.

${findingTable(migration)}

## 4. Review and validate

${findingTable(review)}

## 5. Maintain quantum-safe assets

${findingTable(safe)}

## Resolved since baseline

${report.resolved.length ? findingTable(report.resolved) : '_No baseline was supplied or no findings were resolved._'}

## Coverage limits

${report.coverage.limitations.map((limitation) => `- ${limitation}`).join('\n')}

A scan is discovery evidence, not proof of compliance or complete runtime coverage.
`
}

export function writeArtifacts(
  outDir: string,
  report: ScanReport,
  cbom: Record<string, unknown>,
  sarif: Record<string, unknown>,
  remediation: string,
): string[] {
  fs.mkdirSync(outDir, { recursive: true })
  const outputs: Array<[string, string]> = [
    ['report.json', `${JSON.stringify(report, null, 2)}\n`],
    ['cbom.json', `${JSON.stringify(cbom, null, 2)}\n`],
    ['findings.sarif', `${JSON.stringify(sarif, null, 2)}\n`],
    ['remediation.md', remediation],
  ]
  for (const [name, content] of outputs) fs.writeFileSync(path.join(outDir, name), content, { encoding: 'utf8', mode: 0o600 })
  return outputs.map(([name]) => path.join(outDir, name))
}
