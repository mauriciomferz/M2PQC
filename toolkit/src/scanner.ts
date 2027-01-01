import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import os from 'node:os'
import { spawn } from 'node:child_process'
import { loadConfig, resolveContext } from './config.js'
import { redactText, verifyRedaction } from './redaction.js'
import { calculatePriority, normalizeQuantumRisk, severityBaseScore, stableFindingId } from './risk.js'
import { scanSupplemental } from './supplemental.js'
import { buildCbom, buildRemediation, buildSarif, validateCbom, writeArtifacts } from './exporters.js'
import {
  REPORT_SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION,
  type Finding, type RawCryptoFinding, type RawCryptoReport, type ScanOptions, type ScanReport, type ScanResult,
} from './types.js'

function defaultScannerPath(): string {
  const executable = process.platform === 'win32' ? 'cryptoscan.exe' : 'cryptoscan'
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', executable)
}

const DEFAULT_SCANNER_OUTPUT_LIMIT = 512 * 1024 * 1024
const DEFAULT_SCANNER_TIMEOUT_MS = 15 * 60 * 1000
const STDERR_TAIL_LIMIT = 64 * 1024

function positiveIntegerEnvironment(name: string, fallback: number): number {
  const raw = process.env[name]
  if (!raw) return fallback
  const value = Number(raw)
  if (!Number.isSafeInteger(value) || value <= 0) throw new Error(`${name} must be a positive integer.`)
  return value
}

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024 && bytes % (1024 * 1024) === 0) return `${bytes / (1024 * 1024)} MiB`
  if (bytes >= 1024 && bytes % 1024 === 0) return `${bytes / 1024} KiB`
  return `${bytes} bytes`
}

// The CryptoScan engine matches exclusions with Go's filepath.Match against the
// directory name, the target-relative path, and file basenames. filepath.Match has
// no recursive `**` operator, so a minimatch like `**\/node_modules/**` never
// matches there. Derive the single-segment equivalents the engine can honor
// (`node_modules`, `dist`, `m2pqc-results*`) while keeping the original patterns
// for the supplemental scanner's minimatch evaluation.
function engineCompatibleExclusions(patterns: string[]): string[] {
  const derived: string[] = []
  for (const pattern of patterns) {
    derived.push(pattern)
    const segments = pattern.split('/')
    if (segments.includes('**')) {
      for (const segment of segments) {
        if (segment && segment !== '**') derived.push(segment)
      }
    }
  }
  return [...new Set(derived)]
}

function scannerExclusions(target: string, outDir: string, configured: string[]): string[] {
  const relative = path.relative(target, outDir)
  if (!relative) throw new Error('The artifact output directory must not be the scan target. Choose a separate --out directory.')
  const exclusions = [...configured]
  const insideTarget = relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative)
  if (insideTarget) {
    const outputPattern = relative.split(path.sep).join('/')
    exclusions.push(outputPattern, `${outputPattern}/**`)
  }
  return engineCompatibleExclusions(exclusions)
}

function executeCryptoScan(
  executable: string,
  args: string[],
  outputPath: string,
  outputLimit: number,
  timeoutMs: number,
): Promise<{ stderr: string; code: number | null; signal: NodeJS.Signals | null }> {
  return new Promise((resolve, reject) => {
    const output = fs.createWriteStream(outputPath, { encoding: 'utf8', mode: 0o600 })
    const child = spawn(executable, args, { stdio: ['ignore', 'pipe', 'pipe'] })
    let settled = false
    let stdoutBytes = 0
    let stderrTail = ''
    let timer: NodeJS.Timeout

    const stop = (error: Error) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      child.kill('SIGKILL')
      output.destroy()
      reject(error)
    }

    output.on('error', stop)
    child.once('error', (error: NodeJS.ErrnoException) => {
      if (error.code === 'ENOENT') {
        stop(new Error('CryptoScan was not found. Run npm run setup in the toolkit directory or pass --scanner /path/to/cryptoscan.'))
        return
      }
      stop(new Error(`Could not start CryptoScan: ${error.message}`))
    })
    child.stderr.on('data', (chunk: Buffer) => {
      stderrTail = `${stderrTail}${chunk.toString('utf8')}`.slice(-STDERR_TAIL_LIMIT)
    })
    child.stdout.on('data', (chunk: Buffer) => {
      if (settled) return
      stdoutBytes += chunk.length
      if (stdoutBytes > outputLimit) {
        stop(new Error(
          `CryptoScan output exceeded the ${formatBytes(outputLimit)} safety limit. `
          + 'Exclude generated reports and other large directories, or raise M2PQC_SCANNER_MAX_OUTPUT_BYTES deliberately.',
        ))
        return
      }
      if (!output.write(chunk)) {
        child.stdout.pause()
        output.once('drain', () => child.stdout.resume())
      }
    })
    child.stdout.on('error', stop)
    child.once('close', (code, signal) => {
      if (settled) return
      output.end(() => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        if (code === 0 || code === 1) {
          resolve({ stderr: stderrTail, code, signal })
          return
        }
        if (code === 2 && /panic: runtime error/.test(stderrTail)) {
          const panic = stderrTail.match(/panic: [^\r\n]+/)?.[0] ?? 'panic: runtime error'
          reject(new Error(
            `CryptoScan engine crashed: ${panic}. Run npm run setup to install the M2PQC bounds-safe engine, `
            + 'or provide a patched executable with --scanner. Narrow the target to an application directory.',
          ))
          return
        }
        const termination = signal ? `terminated by signal ${signal}` : `exited with status ${code ?? 'unknown'}`
        reject(new Error(`CryptoScan ${termination}: ${stderrTail.trim() || 'no diagnostic output'}`))
      })
    })
    timer = setTimeout(() => {
      stop(new Error(
        `CryptoScan timed out after ${timeoutMs} ms. Narrow the scan target or raise M2PQC_SCANNER_TIMEOUT_MS deliberately.`,
      ))
    }, timeoutMs)
  })
}

async function runCryptoScan(
  target: string,
  format: 'json' | 'cbom',
  scannerPath: string | undefined,
  exclusions: string[],
): Promise<Record<string, unknown>> {
  const executable = scannerPath ? path.resolve(scannerPath) : defaultScannerPath()
  const outputLimit = positiveIntegerEnvironment('M2PQC_SCANNER_MAX_OUTPUT_BYTES', DEFAULT_SCANNER_OUTPUT_LIMIT)
  const timeoutMs = positiveIntegerEnvironment('M2PQC_SCANNER_TIMEOUT_MS', DEFAULT_SCANNER_TIMEOUT_MS)
  const args = [
    'scan', target, '--format', format, '--include-imports', '--include-quantum-safe', '--no-color', '--pretty',
    ...(exclusions.length ? ['--exclude', exclusions.join(',')] : []),
  ]
  const temporaryDirectory = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'm2pqc-cryptoscan-'))
  const outputPath = path.join(temporaryDirectory, `${format}.json`)

  try {
    const processResult = await executeCryptoScan(executable, args, outputPath, outputLimit, timeoutMs)
    const stdout = await fs.promises.readFile(outputPath, 'utf8')
    try {
      const parsed = JSON.parse(stdout) as Record<string, unknown>
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('the top-level value is not an object')
      }
      if (processResult.code === 1) {
        const expectedReport = format === 'json' ? Array.isArray(parsed.findings) : parsed.bomFormat === 'CycloneDX'
        if (!expectedReport) throw new Error('status 1 did not include the expected finding report')
      }
      return parsed
    } catch (error) {
      const diagnostic = processResult.stderr.trim() ? ` Scanner diagnostic: ${processResult.stderr.trim()}` : ''
      const label = format === 'json' ? 'JSON' : 'CBOM JSON'
      throw new Error(`CryptoScan returned malformed ${label}: ${(error as Error).message}.${diagnostic}`)
    }
  } finally {
    await fs.promises.rm(temporaryDirectory, { recursive: true, force: true })
  }
}

function normalizeFinding(raw: RawCryptoFinding, target: string, config: ReturnType<typeof loadConfig>, options: ScanOptions, secrets: string[]): Finding {
  const absoluteFile = raw.file ?? 'unknown'
  const relativePath = path.isAbsolute(absoluteFile)
    ? path.relative(target, absoluteFile).split(path.sep).join('/')
    : absoluteFile.split(path.sep).join('/')
  const line = raw.line ?? 1
  const column = raw.column ?? 1
  const ruleId = raw.id?.replace(/-\d+-\d+$/, '') ?? 'CRYPTOSCAN-001'
  const category = raw.category ?? 'Cryptographic Asset'
  const kind: Finding['kind'] = raw.findingType === 'secret' ? 'secret'
    : raw.findingType === 'dependency' ? 'dependency'
      : raw.findingType === 'config' ? 'configuration' : 'algorithm'
  const quantumRisk = normalizeQuantumRisk(raw.quantumRisk, raw.algorithm, category)
  const context = resolveContext(relativePath, config, options.overrides)
  const risk = calculatePriority({
    baseScore: severityBaseScore(raw.severity),
    quantumRisk,
    environment: context.environment,
    criticality: context.criticality,
    dataLifetimeYears: context.dataLifetimeYears,
    primitive: raw.primitive,
    purpose: raw.purpose,
    category,
    kind,
  })
  const confidence = raw.confidence === 'HIGH' || raw.confidence === 'LOW' ? raw.confidence : 'MEDIUM'

  return {
    id: stableFindingId(ruleId, relativePath, line, column),
    source: 'cryptoscan',
    ruleId,
    title: raw.type ?? 'Cryptographic finding',
    category,
    kind,
    file: relativePath,
    line,
    column,
    evidence: redactText(raw.context ?? raw.match ?? '', secrets),
    algorithm: raw.algorithm,
    primitive: raw.primitive,
    purpose: raw.purpose,
    quantumRisk,
    severity: risk.severity,
    priority: risk.priority,
    confidence,
    ...context,
    description: raw.description ?? 'Review this cryptographic finding.',
    remediation: raw.remediation ?? 'Review the cryptographic usage and document a migration decision.',
    impact: raw.impact,
    effort: raw.effort,
    tags: raw.tags ?? [],
    references: raw.references ?? [],
    status: 'new',
  }
}

function summarize(findings: Finding[], resolved: Finding[]): ScanReport['summary'] {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  const byQuantumRisk: Record<string, number> = {}
  const byCategory: Record<string, number> = {}
  const algorithms = new Set<string>()

  for (const finding of findings) {
    bySeverity[finding.severity] += 1
    byQuantumRisk[finding.quantumRisk] = (byQuantumRisk[finding.quantumRisk] ?? 0) + 1
    byCategory[finding.category] = (byCategory[finding.category] ?? 0) + 1
    if (finding.algorithm) algorithms.add(finding.algorithm)
  }

  return {
    totalFindings: findings.length,
    newFindings: findings.filter((finding) => finding.status === 'new').length,
    resolvedFindings: resolved.length,
    exposedSecrets: findings.filter((finding) => finding.kind === 'secret').length,
    productionFindings: findings.filter((finding) => finding.environment === 'production').length,
    uniqueAlgorithms: algorithms.size,
    bySeverity,
    byQuantumRisk,
    byCategory,
  }
}

function loadBaseline(baselinePath?: string): Finding[] {
  if (!baselinePath) return []
  const baseline = JSON.parse(fs.readFileSync(path.resolve(baselinePath), 'utf8')) as ScanReport
  if (!Array.isArray(baseline.findings)) throw new Error('Baseline must be an M2PQC report.json file.')
  return baseline.findings
}

export async function scanProject(options: ScanOptions): Promise<ScanResult> {
  const startedAt = new Date()
  const target = path.resolve(options.target)
  if (!fs.existsSync(target) || !fs.statSync(target).isDirectory()) {
    throw new Error(`Scan target is not a readable directory: ${target}`)
  }
  const outDir = path.resolve(options.outDir)
  const config = loadConfig(target, options.configPath)
  const exclusions = scannerExclusions(target, outDir, config.exclude ?? [])
  const supplemental = scanSupplemental({ target, outDir, config, overrides: options.overrides })
  const raw = await runCryptoScan(target, 'json', options.scannerPath, exclusions) as unknown as RawCryptoReport
  const rawCbom = await runCryptoScan(target, 'cbom', options.scannerPath, exclusions)
  const engineFindings = (raw.findings ?? []).map((finding) => normalizeFinding(finding, target, config, options, supplemental.secrets))
  const deduplicated = new Map<string, Finding>()
  for (const finding of [...engineFindings, ...supplemental.findings]) {
    const key = `${finding.ruleId}:${finding.file}:${finding.line}:${finding.column}`
    if (!deduplicated.has(key)) deduplicated.set(key, finding)
  }
  const findings = [...deduplicated.values()].sort((a, b) => b.priority - a.priority || a.file.localeCompare(b.file) || a.line - b.line)

  const baseline = loadBaseline(options.baselinePath)
  if (baseline.length) {
    const baselineIds = new Set(baseline.map((finding) => finding.id))
    findings.forEach((finding) => { finding.status = baselineIds.has(finding.id) ? 'existing' : 'new' })
  }
  const currentIds = new Set(findings.map((finding) => finding.id))
  const resolved = baseline.filter((finding) => !currentIds.has(finding.id))
  const globalContext = resolveContext('', config, options.overrides)
  const completedAt = new Date()

  const report: ScanReport = {
    schemaVersion: REPORT_SCHEMA_VERSION,
    tool: {
      name: TOOL_NAME,
      version: TOOL_VERSION,
      engines: [
        { name: raw.tool?.name ?? 'CryptoScan', version: raw.tool?.version ?? 'unknown' },
        { name: 'M2PQC supplemental analysis', version: TOOL_VERSION },
      ],
    },
    demo: options.demo ?? false,
    context: globalContext,
    scan: {
      target,
      startedAt: startedAt.toISOString(),
      completedAt: completedAt.toISOString(),
      durationMs: completedAt.getTime() - startedAt.getTime(),
      filesScanned: raw.filesScanned ?? 0,
      supplementalFilesScanned: supplemental.filesScanned,
      filesSkipped: (raw.skipped?.files ?? 0) + supplemental.filesSkipped,
      linesScanned: raw.linesScanned ?? 0,
      bytesScanned: raw.bytesScanned ?? 0,
      languages: raw.languageStats ?? {},
    },
    summary: summarize(findings, resolved),
    findings,
    resolved,
    coverage: {
      engineFilesScanned: raw.filesScanned ?? 0,
      supplementalFilesScanned: supplemental.filesScanned,
      skippedFiles: (raw.skipped?.files ?? 0) + supplemental.filesSkipped,
      limitations: [
        ...(supplemental.inaccessiblePaths.length ? [
          `${supplemental.inaccessiblePaths.length} path(s) were unreadable and skipped: ${supplemental.inaccessiblePaths.slice(0, 5).join(', ')}${supplemental.inaccessiblePaths.length > 5 ? `; ${supplemental.inaccessiblePaths.length - 5} more omitted` : ''}.`,
        ] : []),
        'Static source discovery does not prove runtime reachability or enumerate unmanaged KMS/HSM assets.',
        'CryptoScan v1.4.0 does not detect standalone DSA; compound identifiers and unsupported APIs can be missed.',
        'The supplemental resolved-dependency pass currently covers package-lock.json; other lockfiles remain engine-dependent.',
        'Credential detection is pattern-based. A clean result does not prove that secrets are absent.',
        'The PQC token-transport check is a review cue, not confirmation that a PQC token is stored in a cookie.',
        'Image/OCR extraction and live cloud, KMS, network, and container connectors are outside this release.',
      ],
    },
    assurance: {
      cbomSchema: 'CycloneDX 1.6',
      cbomValid: false,
      validationErrors: [],
      redactionVerified: false,
    },
  }

  const cbom = buildCbom(rawCbom, report)
  const validation = validateCbom(cbom)
  report.assurance.cbomValid = validation.valid
  report.assurance.validationErrors = validation.errors
  if (!validation.valid) throw new Error(`CBOM schema validation failed: ${validation.errors.join('; ')}`)

  const initialSarif = buildSarif(report)
  const remediationMarkdown = buildRemediation(report)
  verifyRedaction([report, cbom, initialSarif, remediationMarkdown], supplemental.secrets)
  report.assurance.redactionVerified = true
  const sarif = buildSarif(report)
  const outputFiles = writeArtifacts(outDir, report, cbom, sarif, remediationMarkdown)
  return { report, cbom, sarif, remediationMarkdown, outputFiles }
}
