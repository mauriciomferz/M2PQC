export const TOOL_NAME = 'M2PQC Exposure Toolkit'
export const TOOL_VERSION = '0.3.0'
export const REPORT_SCHEMA_VERSION = '1.0'

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type Environment = 'production' | 'nonprod' | 'test' | 'unknown'
export type Criticality = 'critical' | 'high' | 'medium' | 'low' | 'unknown'
export type QuantumRisk = 'VULNERABLE' | 'PARTIAL' | 'SAFE' | 'HYBRID' | 'UNKNOWN' | 'NOT_APPLICABLE'
export type FindingStatus = 'new' | 'existing'

export interface ScanContext {
  pattern?: string
  service?: string
  owner?: string
  environment?: Environment
  criticality?: Criticality
  dataLifetimeYears?: number
}

export interface ToolkitConfig extends ScanContext {
  exclude?: string[]
  contexts?: ScanContext[]
}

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
  environment: Environment
  service: string
  owner: string
  criticality: Criticality
  dataLifetimeYears?: number
  description: string
  remediation: string
  impact?: string
  effort?: string
  tags: string[]
  references: string[]
  status: FindingStatus
  dependencyVersion?: string
}

export interface ScanStats {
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

export interface ReportSummary {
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

export interface ScanReport {
  schemaVersion: string
  tool: {
    name: string
    version: string
    engines: Array<{ name: string; version: string }>
  }
  demo: boolean
  context: Required<Pick<ScanContext, 'service' | 'owner' | 'environment' | 'criticality'>> & {
    dataLifetimeYears?: number
  }
  scan: ScanStats
  summary: ReportSummary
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

export interface ScanOptions {
  target: string
  outDir: string
  configPath?: string
  scannerPath?: string
  baselinePath?: string
  demo?: boolean
  overrides?: ScanContext
}

export interface ScanResult {
  report: ScanReport
  cbom: Record<string, unknown>
  sarif: Record<string, unknown>
  remediationMarkdown: string
  outputFiles: string[]
}

export interface SupplementalResult {
  findings: Finding[]
  secrets: string[]
  filesScanned: number
  filesSkipped: number
  inaccessiblePaths: string[]
}

export interface RawCryptoFinding {
  id?: string
  type?: string
  findingType?: string
  category?: string
  file?: string
  line?: number
  column?: number
  context?: string
  match?: string
  severity?: number
  quantumRisk?: string
  confidence?: string
  algorithm?: string
  primitive?: string
  purpose?: string
  description?: string
  remediation?: string
  impact?: string
  effort?: string
  tags?: string[]
  references?: string[]
}

export interface RawCryptoReport {
  tool?: { name?: string; version?: string }
  findings?: RawCryptoFinding[]
  scanTime?: string
  scanDuration?: number
  filesScanned?: number
  linesScanned?: number
  bytesScanned?: number
  languageStats?: Record<string, number>
  skipped?: { files?: number }
}

export const severityRank: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
}

export function severityFromScore(score: number): Severity {
  if (score >= 85) return 'critical'
  if (score >= 65) return 'high'
  if (score >= 40) return 'medium'
  if (score >= 15) return 'low'
  return 'info'
}
