import fs from 'node:fs'
import path from 'node:path'
import { isExcluded, resolveContext } from './config.js'
import { redactText } from './redaction.js'
import { calculatePriority, stableFindingId } from './risk.js'
import type { Finding, QuantumRisk, ScanContext, SupplementalResult, ToolkitConfig } from './types.js'

const ignoredDirectories = new Set([
  '.git', '.svn', '.hg', 'node_modules', 'dist', 'build', 'out', 'coverage', '.next', '.nuxt',
  'target', 'vendor', 'venv', '.venv', '__pycache__', 'bin', 'demo-output', 'verification',
])
const supportedExtensions = new Set([
  '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.java', '.go', '.rb', '.php', '.cs',
  '.c', '.cc', '.cpp', '.h', '.hpp', '.rs', '.swift', '.kt', '.json', '.yaml', '.yml', '.toml',
  '.xml', '.config', '.conf', '.ini', '.env', '.key', '.pem', '.crt', '.properties', '.mod',
])
const cryptoDependencies = new Set([
  'jsonwebtoken', 'jose', 'node-jose', 'crypto-js', 'elliptic', 'node-forge', '@noble/curves',
  '@noble/post-quantum', 'jsonwebtoken', 'jwa', 'jws', 'openid-client',
])

type SupplementalInput = {
  target: string
  outDir: string
  config: ToolkitConfig
  overrides?: ScanContext
}

function createFinding(input: {
  target: string
  relativePath: string
  line: number
  column: number
  evidence: string
  ruleId: string
  title: string
  category: string
  kind: Finding['kind']
  quantumRisk: QuantumRisk
  baseScore: number
  description: string
  remediation: string
  algorithm?: string
  primitive?: string
  purpose?: string
  confidence?: Finding['confidence']
  tags?: string[]
  references?: string[]
  dependencyVersion?: string
  config: ToolkitConfig
  overrides?: ScanContext
}): Finding {
  const context = resolveContext(input.relativePath, input.config, input.overrides)
  const risk = calculatePriority({
    baseScore: input.baseScore,
    quantumRisk: input.quantumRisk,
    environment: context.environment,
    criticality: context.criticality,
    dataLifetimeYears: context.dataLifetimeYears,
    primitive: input.primitive,
    purpose: input.purpose,
    category: input.category,
    kind: input.kind,
  })

  return {
    id: stableFindingId(input.ruleId, input.relativePath, input.line, input.column),
    source: 'm2pqc',
    ruleId: input.ruleId,
    title: input.title,
    category: input.category,
    kind: input.kind,
    file: input.relativePath,
    line: input.line,
    column: input.column,
    evidence: redactText(input.evidence),
    algorithm: input.algorithm,
    primitive: input.primitive,
    purpose: input.purpose,
    quantumRisk: input.quantumRisk,
    severity: risk.severity,
    priority: risk.priority,
    confidence: input.confidence ?? 'HIGH',
    ...context,
    description: input.description,
    remediation: input.remediation,
    tags: input.tags ?? [],
    references: input.references ?? [],
    status: 'new',
    dependencyVersion: input.dependencyVersion,
  }
}

function shouldRead(filePath: string): boolean {
  const base = path.basename(filePath)
  return supportedExtensions.has(path.extname(base).toLowerCase()) || base === '.env' || base === 'package-lock.json'
}

export function scanSupplemental(input: SupplementalInput): SupplementalResult {
  const findings: Finding[] = []
  const secrets: string[] = []
  const seenSecrets = new Set<string>()
  let filesScanned = 0
  let filesSkipped = 0
  const inaccessiblePaths: string[] = []
  const outputRoot = path.resolve(input.outDir)
  const targetRoot = path.resolve(input.target)

  const recordInaccessible = (absolute: string) => {
    filesSkipped += 1
    inaccessiblePaths.push(path.relative(targetRoot, absolute).split(path.sep).join('/') || '.')
  }

  const addSecret = (relativePath: string, line: string, lineNumber: number, column: number, value: string) => {
    const key = `${relativePath}:${lineNumber}:${value}`
    if (seenSecrets.has(key) || /^(REDACTED|\$\{|<\{\{?)/.test(value)) return
    seenSecrets.add(key)
    secrets.push(value)
    findings.push(createFinding({
      target: input.target,
      relativePath,
      line: lineNumber,
      column,
      evidence: redactText(line, [value]),
      ruleId: 'M2-SECRET-001',
      title: 'Exposed service API credential',
      category: 'Credential Exposure',
      kind: 'secret',
      quantumRisk: 'NOT_APPLICABLE',
      baseScore: 88,
      description: 'A service credential appears to be stored directly in source or configuration. Its value is intentionally excluded from every report.',
      remediation: 'Revoke or rotate the credential, remove it from source and history, move it to an approved secrets manager, and review recent usage for misuse.',
      purpose: 'authentication',
      confidence: 'HIGH',
      tags: ['secret', 'api-key', 'redacted', 'contain-immediately'],
      config: input.config,
      overrides: input.overrides,
    }))
  }

  const visit = (directory: string) => {
    let entries: fs.Dirent[]
    try {
      entries = fs.readdirSync(directory, { withFileTypes: true })
    } catch {
      recordInaccessible(directory)
      return
    }
    for (const entry of entries) {
      const absolute = path.join(directory, entry.name)
      if (path.resolve(absolute) === outputRoot || path.resolve(absolute).startsWith(`${outputRoot}${path.sep}`)) continue
      const relativePath = path.relative(targetRoot, absolute).split(path.sep).join('/')
      if (entry.isDirectory()) {
        if (ignoredDirectories.has(entry.name) || isExcluded(relativePath, input.config)) {
          filesSkipped += 1
          continue
        }
        visit(absolute)
        continue
      }
      if (!entry.isFile() || !shouldRead(absolute) || isExcluded(relativePath, input.config)) continue
      let stat: fs.Stats
      try {
        stat = fs.statSync(absolute)
      } catch {
        recordInaccessible(absolute)
        continue
      }
      if (stat.size > 2_000_000) {
        filesSkipped += 1
        continue
      }
      let content: string
      try {
        content = fs.readFileSync(absolute, 'utf8')
      } catch {
        recordInaccessible(absolute)
        continue
      }
      if (content.includes('\0')) {
        filesSkipped += 1
        continue
      }
      filesScanned += 1
      const lines = content.split(/\r?\n/)

      lines.forEach((line, index) => {
        const lineNumber = index + 1
        const quoted = /([A-Za-z0-9_-]*(?:api[_-]?key|client[_-]?secret|access[_-]?token|signing[_-]?secret)[A-Za-z0-9_-]*)\s*[:=]\s*(["'])([^"'\r\n]{16,})\2/gi
        for (const match of line.matchAll(quoted)) addSecret(relativePath, line, lineNumber, (match.index ?? 0) + 1, match[3])

        const unquoted = /([A-Za-z0-9_-]*(?:api[_-]?key|client[_-]?secret|access[_-]?token|signing[_-]?secret)[A-Za-z0-9_-]*)\s*=\s*([A-Za-z0-9_.\/+=-]{20,})/gi
        for (const match of line.matchAll(unquoted)) addSecret(relativePath, line, lineNumber, (match.index ?? 0) + 1, match[2])

        const commonTokens = /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b/g
        for (const match of line.matchAll(commonTokens)) addSecret(relativePath, line, lineNumber, (match.index ?? 0) + 1, match[0])

        const jwtRsa = line.match(/\b(RS|PS)(256|384|512)\b/)
        if (jwtRsa) {
          const bits = jwtRsa[2]
          const pss = jwtRsa[1] === 'PS'
          findings.push(createFinding({
            target: input.target, relativePath, line: lineNumber, column: (jwtRsa.index ?? 0) + 1,
            evidence: line, ruleId: 'M2-JWT-RSA-001', title: 'JWT protected by an RSA signature',
            category: 'Signature Exposure', kind: 'algorithm', quantumRisk: 'VULNERABLE', baseScore: 68,
            algorithm: `${pss ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5'}-SHA-${bits}`, primitive: 'signature', purpose: 'authentication',
            description: 'A JWT algorithm identifier selects an RSA-based signature, which is vulnerable to Shor’s algorithm.',
            remediation: 'Plan token-signature migration to ML-DSA or a hybrid approach. Measure token size and verifier interoperability before changing production issuers.',
            tags: ['jwt', 'signature', 'trust-now-forge-later'], references: ['https://csrc.nist.gov/pubs/fips/204/final'],
            config: input.config, overrides: input.overrides,
          }))
        }

        const jwtEcdsa = line.match(/\bES(256|384|512)\b/)
        if (jwtEcdsa) {
          findings.push(createFinding({
            target: input.target, relativePath, line: lineNumber, column: (jwtEcdsa.index ?? 0) + 1,
            evidence: line, ruleId: 'M2-JWT-ECDSA-001', title: 'JWT protected by an ECDSA signature',
            category: 'Signature Exposure', kind: 'algorithm', quantumRisk: 'VULNERABLE', baseScore: 68,
            algorithm: `ECDSA-SHA-${jwtEcdsa[1]}`, primitive: 'signature', purpose: 'authentication',
            description: 'A JWT algorithm identifier selects ECDSA, which is vulnerable to Shor’s algorithm.',
            remediation: 'Plan token-signature migration to ML-DSA or a hybrid approach and test all relying parties before cutover.',
            tags: ['jwt', 'signature', 'trust-now-forge-later'], references: ['https://csrc.nist.gov/pubs/fips/204/final'],
            config: input.config, overrides: input.overrides,
          }))
        }

        if (/\bMODE_ECB\b|\bAES[/_-]ECB\b/i.test(line)) {
          findings.push(createFinding({
            target: input.target, relativePath, line: lineNumber, column: Math.max(1, line.search(/ECB/i) + 1),
            evidence: line, ruleId: 'M2-AES-ECB-001', title: 'AES used in ECB mode',
            category: 'Weak Cryptographic Mode', kind: 'algorithm', quantumRisk: 'PARTIAL', baseScore: 75,
            algorithm: 'AES-ECB', primitive: 'block-cipher', purpose: 'encryption',
            description: 'ECB mode does not hide patterns across blocks and is unsuitable for general data encryption.',
            remediation: 'Replace ECB with an authenticated encryption mode such as AES-GCM, using unique nonces and a reviewed key-management design.',
            tags: ['aes', 'ecb', 'classical-weakness'], config: input.config, overrides: input.overrides,
          }))
        }
      })

      if (/ML-DSA|Dilithium/i.test(content)) {
        lines.forEach((line, index) => {
          if (!/\.cookie\s*\(|Set-Cookie/i.test(line)) return
          findings.push(createFinding({
            target: input.target, relativePath, line: index + 1, column: Math.max(1, line.search(/cookie/i) + 1),
            evidence: line, ruleId: 'M2-PQC-TRANSPORT-001', title: 'Review PQC token transport size',
            category: 'Token Transport', kind: 'configuration', quantumRisk: 'UNKNOWN', baseScore: 68,
            purpose: 'authentication', confidence: 'MEDIUM',
            description: 'This file selects ML-DSA and also writes a cookie. If the cookie carries an ML-DSA token, browser and proxy size limits can break authentication.',
            remediation: 'Measure the complete signed token and header size. Prefer reference-based sessions for cookies or explicitly validated header limits; test browsers, proxies, and ingress tiers.',
            tags: ['pqc', 'token-size', 'cookie', 'interoperability'], config: input.config, overrides: input.overrides,
          }))
        })
      }

      if (path.basename(absolute) === 'package-lock.json') {
        try {
          const lock = JSON.parse(content) as { packages?: Record<string, { version?: string }> }
          for (const [packagePath, metadata] of Object.entries(lock.packages ?? {})) {
            const name = packagePath.split('node_modules/').pop()
            if (!name || !cryptoDependencies.has(name)) continue
            const lineNumber = Math.max(1, lines.findIndex((line) => line.includes(packagePath)) + 1)
            findings.push(createFinding({
              target: input.target, relativePath, line: lineNumber, column: 1,
              evidence: `Resolved dependency: ${name}@${metadata.version ?? 'unknown'}`,
              ruleId: 'M2-DEPENDENCY-001', title: `Resolved cryptographic dependency: ${name}`,
              category: 'Resolved Crypto Dependency', kind: 'dependency', quantumRisk: 'UNKNOWN', baseScore: 30,
              description: 'A cryptography-related package appears in the resolved dependency tree. Presence alone is not a vulnerability; reachability and usage require review.',
              remediation: 'Map signing, verification, encryption, and key-establishment paths through this dependency and check for PQC-capable versions or wrappers.',
              dependencyVersion: metadata.version, confidence: 'HIGH', tags: ['dependency', 'transitive-inventory'],
              config: input.config, overrides: input.overrides,
            }))
          }
        } catch {
          // The cryptographic engine reports malformed manifests; this pass ignores them.
        }
      }
    }
  }

  visit(targetRoot)
  return { findings, secrets, filesScanned, filesSkipped, inaccessiblePaths }
}
