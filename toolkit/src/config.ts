import fs from 'node:fs'
import path from 'node:path'
import { minimatch } from 'minimatch'
import type { Environment, ScanContext, ToolkitConfig } from './types.js'

const testPath = /(^|\/)(test|tests|spec|specs|__tests__|testdata|fixtures)(\/|\.|$)|\.(test|spec)\.[^.]+$/i
const nonprodPath = /(^|\/)(nonprod|non-prod|development|dev|staging|stage|qa)(\/|\.|$)|[._-](nonprod|dev|staging|qa)([._-]|$)/i
const productionPath = /(^|\/)(production|prod|live)(\/|\.|$)|[._-](prod|production)([._-]|$)/i

export function inferEnvironment(relativePath: string): Environment {
  if (testPath.test(relativePath)) return 'test'
  if (nonprodPath.test(relativePath)) return 'nonprod'
  if (productionPath.test(relativePath)) return 'production'
  return 'unknown'
}

export function loadConfig(target: string, explicitPath?: string): ToolkitConfig {
  const configPath = explicitPath ? path.resolve(explicitPath) : path.join(target, '.m2pqc.json')
  if (!fs.existsSync(configPath)) return {}

  let parsed: unknown
  try {
    parsed = JSON.parse(fs.readFileSync(configPath, 'utf8'))
  } catch (error) {
    throw new Error(`Cannot parse toolkit config ${configPath}: ${(error as Error).message}`)
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Toolkit config ${configPath} must contain a JSON object.`)
  }

  return parsed as ToolkitConfig
}

export function resolveContext(
  relativePath: string,
  config: ToolkitConfig,
  overrides?: ScanContext,
): Required<Pick<ScanContext, 'service' | 'owner' | 'environment' | 'criticality'>> & { dataLifetimeYears?: number } {
  const matching = (config.contexts ?? []).find((context) =>
    context.pattern ? minimatch(relativePath, context.pattern, { dot: true }) : false,
  )
  const inferred = inferEnvironment(relativePath)
  const defaults: ScanContext = {
    service: config.service,
    owner: config.owner,
    environment: config.environment,
    criticality: config.criticality,
    dataLifetimeYears: config.dataLifetimeYears,
  }
  const definedOverrides = Object.fromEntries(
    Object.entries(overrides ?? {}).filter(([, value]) => value !== undefined),
  ) as ScanContext
  const merged = { ...defaults, ...matching, ...definedOverrides }
  return {
    service: merged.service ?? 'Unassigned service',
    owner: merged.owner ?? 'Unassigned owner',
    environment: overrides?.environment ?? matching?.environment ?? (inferred !== 'unknown' ? inferred : config.environment ?? 'unknown'),
    criticality: merged.criticality ?? 'unknown',
    dataLifetimeYears: merged.dataLifetimeYears,
  }
}

export function isExcluded(relativePath: string, config: ToolkitConfig): boolean {
  return (config.exclude ?? []).some((pattern) => minimatch(relativePath, pattern, { dot: true }))
}
