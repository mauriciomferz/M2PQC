import { createHash } from 'node:crypto'
import { severityFromScore, type Criticality, type Environment, type Finding, type QuantumRisk } from './types.js'

export function stableFindingId(ruleId: string, file: string, line: number, column = 0): string {
  const digest = createHash('sha256').update(`${ruleId}:${file}:${line}:${column}`).digest('hex').slice(0, 16)
  return `m2-${digest}`
}

export function normalizeQuantumRisk(value: string | undefined, algorithm?: string, category?: string): QuantumRisk {
  const upperAlgorithm = algorithm?.toUpperCase() ?? ''
  if (/SHA-?1|MD5|DES|RC4|BLOWFISH/.test(upperAlgorithm) || /Deprecated Hash|Broken/.test(category ?? '')) {
    return 'NOT_APPLICABLE'
  }
  if (/Secret Detection|Configuration/.test(category ?? '') && !upperAlgorithm) return 'NOT_APPLICABLE'
  if (value === 'VULNERABLE' || value === 'PARTIAL' || value === 'SAFE' || value === 'HYBRID') return value
  return 'UNKNOWN'
}

export function calculatePriority(input: {
  baseScore: number
  quantumRisk: QuantumRisk
  environment: Environment
  criticality: Criticality
  dataLifetimeYears?: number
  primitive?: string
  purpose?: string
  category: string
  kind: Finding['kind']
}): { priority: number; severity: Finding['severity'] } {
  const exposure = input.kind === 'secret' || /Secret Detection/.test(input.category)
  let score = input.baseScore

  if (input.environment === 'production') score += 8
  if (input.environment === 'test' && !exposure) score -= 8
  if (input.criticality === 'critical') score += 8
  if (input.criticality === 'high') score += 4

  const longLivedUse = /signature|pke|kem|key-agreement|encryption|authentication|signing/i.test(
    `${input.primitive ?? ''} ${input.purpose ?? ''}`,
  )
  if ((input.dataLifetimeYears ?? 0) >= 10 && longLivedUse && !exposure) score += 8
  if (input.quantumRisk === 'SAFE' || input.quantumRisk === 'HYBRID') score = Math.min(score, 12)
  if (input.kind === 'dependency') score = Math.min(score, 45)
  if (/Library Import/.test(input.category)) score = Math.min(score, 15)
  if (exposure) score = Math.max(score, input.environment === 'production' ? 90 : 72)

  const priority = Math.max(0, Math.min(100, Math.round(score)))
  return { priority, severity: severityFromScore(priority) }
}

export function severityBaseScore(severity: number | undefined): number {
  return [5, 25, 45, 70, 88][severity ?? 0] ?? 20
}
