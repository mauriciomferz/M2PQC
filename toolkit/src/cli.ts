#!/usr/bin/env node
import path from 'node:path'
import fs from 'node:fs'
import { Command, InvalidArgumentError } from 'commander'
import { scanProject } from './scanner.js'
import { validateCbom } from './exporters.js'
import {
  DEFAULT_BACKUP_SIGNATURE_PROFILE,
  DEFAULT_KEM_PROFILE,
  DEFAULT_SELF_TEST_PROFILES,
  DEFAULT_SIGNATURE_PROFILE,
  PQC_PROFILES,
  createMigrationPlan,
  runPqcSelfTest,
  writeAgilityArtifacts,
} from './agility.js'
import {
  DEFAULT_INTEROP_PROFILES,
  runCrossImplementationTests,
  runNistKnownAnswerTests,
  writeQualificationArtifacts,
} from './qualification.js'
import type { ScanReport } from './types.js'
import { severityRank, TOOL_NAME, TOOL_VERSION, type Criticality, type Environment, type Severity } from './types.js'

const program = new Command()
program
  .name('m2pqc-scan')
  .description(`${TOOL_NAME}: local-first cryptographic exposure discovery and remediation`)
  .version(TOOL_VERSION)

function positiveNumber(value: string): number {
  const parsed = Number(value)
  if (!Number.isFinite(parsed) || parsed < 0) throw new InvalidArgumentError('Expected a non-negative number.')
  return parsed
}

const DEFAULT_REPORT_SIZE_LIMIT = 512 * 1024 * 1024

function reportSizeLimit(): number {
  const raw = process.env.M2PQC_MAX_REPORT_BYTES
  if (!raw) return DEFAULT_REPORT_SIZE_LIMIT
  const value = Number(raw)
  if (!Number.isSafeInteger(value) || value <= 0) throw new Error('M2PQC_MAX_REPORT_BYTES must be a positive integer.')
  return value
}

function formatFileSize(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${bytes} bytes`
}

function readMigrationReport(file: string): ScanReport {
  const reportPath = path.resolve(file)
  const stat = fs.statSync(reportPath)
  if (!stat.isFile()) throw new Error('Migration input must be a regular M2PQC report.json file.')
  const limit = reportSizeLimit()
  if (stat.size > limit) {
    throw new Error(
      `Report size ${formatFileSize(stat.size)} exceeds the configured ${formatFileSize(limit)} limit. `
      + 'Raise M2PQC_MAX_REPORT_BYTES deliberately or generate a narrower scan report.',
    )
  }
  return JSON.parse(fs.readFileSync(reportPath, 'utf8')) as ScanReport
}

program.command('scan')
  .description('Scan a local source directory and write redacted security artifacts.')
  .argument('<target>', 'Local directory to scan')
  .option('--out <directory>', 'Artifact output directory', 'm2pqc-results')
  .option('--config <file>', 'Path to .m2pqc.json')
  .option('--scanner <file>', 'Path to the CryptoScan executable')
  .option('--baseline <file>', 'Previous M2PQC report.json for new/resolved comparison')
  .option('--service <name>', 'Service name used when no path context overrides it')
  .option('--owner <owner>', 'Default remediation owner')
  .option('--environment <environment>', 'production, nonprod, test, or unknown')
  .option('--criticality <criticality>', 'critical, high, medium, low, or unknown')
  .option('--data-lifetime-years <years>', 'Required confidentiality or trust lifetime', positiveNumber)
  .option('--fail-on <severity>', 'Exit 1 at info, low, medium, high, or critical', 'critical')
  .option('--demo', 'Mark output as a synthetic demonstration', false)
  .action(async (target: string, options) => {
    const failOn = options.failOn as Severity | 'none'
    if (failOn !== 'none' && !(failOn in severityRank)) throw new Error(`Unknown --fail-on severity: ${failOn}`)
    const result = await scanProject({
      target,
      outDir: options.out,
      configPath: options.config,
      scannerPath: options.scanner,
      baselinePath: options.baseline,
      demo: options.demo,
      overrides: {
        service: options.service,
        owner: options.owner,
        environment: options.environment as Environment | undefined,
        criticality: options.criticality as Criticality | undefined,
        dataLifetimeYears: options.dataLifetimeYears,
      },
    })
    const { summary, assurance } = result.report
    console.log(`\n${TOOL_NAME}`)
    console.log(`Findings: ${summary.totalFindings} (${summary.bySeverity.critical} critical, ${summary.bySeverity.high} high)`)
    console.log(`Credential exposures: ${summary.exposedSecrets}`)
    console.log(`Quantum-vulnerable: ${summary.byQuantumRisk.VULNERABLE ?? 0}`)
    console.log(`Baseline: ${summary.newFindings} new, ${summary.resolvedFindings} resolved`)
    console.log(`CBOM: ${assurance.cbomValid ? 'schema valid' : 'invalid'}; evidence redaction: ${assurance.redactionVerified ? 'verified' : 'failed'}`)
    console.log('Artifacts:')
    result.outputFiles.forEach((file) => console.log(`  ${path.relative(process.cwd(), file)}`))

    if (failOn !== 'none' && result.report.findings.some((finding) => severityRank[finding.severity] >= severityRank[failOn])) {
      process.exitCode = 1
    }
  })

program.command('validate')
  .description('Validate a CBOM against the bundled official CycloneDX 1.6 schema.')
  .argument('<cbom>', 'Path to cbom.json')
  .action((file: string) => {
    const cbom = JSON.parse(fs.readFileSync(path.resolve(file), 'utf8')) as Record<string, unknown>
    const result = validateCbom(cbom)
    if (!result.valid) {
      console.error(result.errors.join('\n'))
      process.exitCode = 1
      return
    }
    console.log('Valid CycloneDX 1.6 CBOM.')
  })

const agility = program.command('agility')
  .description('Plan and exercise explicit FIPS 203/204/205 algorithm migrations with the local OpenSSL provider.')

agility.command('profiles')
  .description('List every approved ML-KEM, ML-DSA, and SLH-DSA profile.')
  .option('--json', 'Write machine-readable JSON', false)
  .action((options) => {
    if (options.json) {
      console.log(JSON.stringify(PQC_PROFILES, null, 2))
      return
    }
    for (const profile of PQC_PROFILES) {
      console.log(`${profile.id.padEnd(26)} ${profile.standard}  category ${profile.securityCategory}  ${profile.kind}`)
    }
  })

agility.command('self-test')
  .description('Generate ephemeral keys and run positive and tamper tests without writing private material.')
  .option('--profile <profile...>', 'One or more explicit profile IDs')
  .action((options) => {
    const profiles = options.profile ?? DEFAULT_SELF_TEST_PROFILES
    const result = runPqcSelfTest(profiles)
    for (const test of result.tests) {
      const size = test.kind === 'signature' ? `signature ${test.signatureBytes} bytes` : `ciphertext ${test.ciphertextBytes} bytes`
      console.log(`PASS ${test.profile}: ${size}; valid round trip; tampering rejected`)
    }
    console.log(`Provider: ${result.provider.name} ${result.provider.openssl}; CMVP validation claim: none`)
  })

agility.command('plan')
  .description('Create a migration plan from report.json and self-test every selected target profile.')
  .argument('<report>', 'Path to an M2PQC report.json')
  .option('--out <directory>', 'Artifact output directory', 'm2pqc-agility')
  .option('--kem <profile>', 'Explicit FIPS 203 target', DEFAULT_KEM_PROFILE)
  .option('--signature <profile>', 'Explicit FIPS 204 target', DEFAULT_SIGNATURE_PROFILE)
  .option('--backup-signature <profile>', 'Explicit FIPS 205 alternative', DEFAULT_BACKUP_SIGNATURE_PROFILE)
  .action((file: string, options) => {
    const report = readMigrationReport(file)
    const plan = createMigrationPlan(report, {
      kemProfile: options.kem,
      signatureProfile: options.signature,
      backupSignatureProfile: options.backupSignature,
    })
    const selfTest = runPqcSelfTest([options.kem, options.signature, options.backupSignature])
    const artifacts = writeAgilityArtifacts(path.resolve(options.out), plan, selfTest)
    console.log(`Migration plan: ${plan.summary.replace} replacement(s), ${plan.summary.review} manual review item(s)`)
    console.log(`Targets: ${plan.selectedProfiles.kem}, ${plan.selectedProfiles.signature}, ${plan.selectedProfiles.backupSignature}`)
    console.log('No source files were rewritten and no production cutover was performed.')
    artifacts.forEach((artifact) => console.log(`  ${path.relative(process.cwd(), artifact)}`))
  })

const qualify = program.command('qualify')
  .description('Run pinned NIST known-answer and independent cross-implementation qualification suites.')

qualify.command('kat')
  .description('Run offline selected NIST ACVP known-answer tests against Node.js/OpenSSL.')
  .option('--vectors <file>', 'Pinned NIST vector bundle (defaults to the bundled verified selection)')
  .option('--out <directory>', 'Artifact output directory', 'm2pqc-qualification')
  .action((options) => {
    const knownAnswer = runNistKnownAnswerTests(options.vectors)
    const artifacts = writeQualificationArtifacts(path.resolve(options.out), { knownAnswer })
    console.log(`NIST known-answer cases: ${knownAnswer.summary.total} passed`)
    console.log(`  Key generation: ${knownAnswer.summary.keyGeneration}; ML-KEM decapsulation: ${knownAnswer.summary.kemDecapsulation}`)
    console.log(`  Signature verification: ${knownAnswer.summary.acceptedSignatures} accepted, ${knownAnswer.summary.rejectedSignatures} rejected`)
    console.log(`Vector bundle: ${knownAnswer.source.bundleSha256}`)
    artifacts.forEach((artifact) => console.log(`  ${path.relative(process.cwd(), artifact)}`))
  })

qualify.command('interoperability')
  .description('Run two-way primitive tests between OpenSSL and the pinned development-only Noble oracle.')
  .option('--profile <profile...>', 'One or more explicit profile IDs')
  .option('--out <directory>', 'Artifact output directory', 'm2pqc-qualification')
  .action(async (options) => {
    const interoperability = await runCrossImplementationTests(options.profile ?? DEFAULT_INTEROP_PROFILES)
    const artifacts = writeQualificationArtifacts(path.resolve(options.out), { interoperability })
    console.log(`Cross-implementation profiles: ${interoperability.summary.profiles} passed`)
    console.log(`Two-way primitive operations: ${interoperability.summary.twoWayOperations}`)
    console.log('Oracle: @noble/post-quantum 0.8.1 (development-only; no production or CMVP claim)')
    artifacts.forEach((artifact) => console.log(`  ${path.relative(process.cwd(), artifact)}`))
  })

qualify.command('all')
  .description('Run both qualification suites and write a combined non-approval evidence summary.')
  .option('--vectors <file>', 'Pinned NIST vector bundle (defaults to the bundled verified selection)')
  .option('--profile <profile...>', 'Explicit interoperability profile IDs')
  .option('--out <directory>', 'Artifact output directory', 'm2pqc-qualification')
  .action(async (options) => {
    const knownAnswer = runNistKnownAnswerTests(options.vectors)
    const interoperability = await runCrossImplementationTests(options.profile ?? DEFAULT_INTEROP_PROFILES)
    const artifacts = writeQualificationArtifacts(path.resolve(options.out), { knownAnswer, interoperability })
    console.log(`PASS: ${knownAnswer.summary.total} known-answer cases; ${interoperability.summary.profiles} interoperability profiles`)
    console.log(`Two-way primitive operations: ${interoperability.summary.twoWayOperations}`)
    console.log('Evidence only: production approval, HSM custody, and CMVP validation claims remain none.')
    artifacts.forEach((artifact) => console.log(`  ${path.relative(process.cwd(), artifact)}`))
  })

program.parseAsync().catch((error: Error) => {
  console.error(`Error: ${error.message}`)
  process.exitCode = 1
})
