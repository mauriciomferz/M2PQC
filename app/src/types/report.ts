export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type QuantumRisk = 'VULNERABLE' | 'PARTIAL' | 'SAFE' | 'HYBRID' | 'UNKNOWN' | 'NOT_APPLICABLE'

export interface Finding {
  id: string
  source: 'cryptoscan' | 'm2pqc'
  ruleId: string
  title: string
  category: string
  kind: 'algorithm' | 'secret' | 'dependency' | 'configuration' | 'key-management' | 'protocol'
  file: string
  line: number
  column: number
  evidence: string
  algorithm?: string
  primitive?: string
  purpose?: string
  quantumRisk: QuantumRisk
  severity: Severity
  priority: number
  confidence: 'HIGH' | 'MEDIUM' | 'LOW'
  environment: 'production' | 'nonprod' | 'test' | 'unknown'
  service: string
  owner: string
  criticality: 'critical' | 'high' | 'medium' | 'low' | 'unknown'
  dataLifetimeYears?: number
  description: string
  remediation: string
  impact?: string
  effort?: string
  tags: string[]
  references: string[]
  status: 'new' | 'existing'
  dependencyVersion?: string
}

export interface ScanReport {
  schemaVersion: string
  tool: {
    name: string
    version: string
    engines: Array<{ name: string; version: string }>
  }
  demo: boolean
  context: {
    service: string
    owner: string
    environment: string
    criticality: string
    dataLifetimeYears?: number
  }
  scan: {
    target: string
    startedAt: string
    completedAt: string
    durationMs: number
    filesScanned: number
    supplementalFilesScanned: number
    filesSkipped: number
    linesScanned: number
    bytesScanned: number
    languages: Record<string, number>
  }
  summary: {
    totalFindings: number
    newFindings: number
    resolvedFindings: number
    exposedSecrets: number
    productionFindings: number
    uniqueAlgorithms: number
    bySeverity: Record<Severity, number>
    byQuantumRisk: Record<string, number>
    byCategory: Record<string, number>
  }
  findings: Finding[]
  resolved: Finding[]
  coverage: {
    engineFilesScanned: number
    supplementalFilesScanned: number
    skippedFiles: number
    limitations: string[]
  }
  assurance: {
    cbomSchema: 'CycloneDX 1.6'
    cbomValid: boolean
    validationErrors: string[]
    redactionVerified: boolean
  }
}

export function isScanReport(value: unknown): value is ScanReport {
  if (!value || typeof value !== 'object') return false
  const report = value as Partial<ScanReport>
  return report.schemaVersion === '1.0'
    && typeof report.context?.service === 'string'
    && typeof report.scan?.completedAt === 'string'
    && typeof report.summary?.totalFindings === 'number'
    && Array.isArray(report.findings)
    && Array.isArray(report.resolved)
    && Array.isArray(report.coverage?.limitations)
    && typeof report.assurance?.cbomValid === 'boolean'
    && report.findings.every((finding) => finding && typeof finding.id === 'string'
      && typeof finding.title === 'string' && typeof finding.file === 'string'
      && typeof finding.severity === 'string' && typeof finding.remediation === 'string')
}
