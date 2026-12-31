import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { execFile } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { after, before, beforeEach, mock, test } from 'node:test'
import { scanProject } from '../dist/index.js'

const execFileAsync = promisify(execFile)
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const fixture = path.join(root, '.scanner-process-test')
const target = path.join(fixture, 'target')
const scanner = path.join(fixture, 'fake-cryptoscan.mjs')
const argumentsLog = path.join(fixture, 'arguments.jsonl')
const savedEnvironment = {
  maxOutput: process.env.M2PQC_SCANNER_MAX_OUTPUT_BYTES,
  timeout: process.env.M2PQC_SCANNER_TIMEOUT_MS,
  mode: process.env.FAKE_SCANNER_MODE,
  argumentsLog: process.env.FAKE_SCANNER_ARGUMENTS_LOG,
  padding: process.env.FAKE_SCANNER_PADDING,
}

function restoreEnvironment(name, value) {
  if (value === undefined) delete process.env[name]
  else process.env[name] = value
}

function scanOptions(outDir) {
  return { target, outDir, scannerPath: scanner, demo: true }
}

before(() => {
  fs.mkdirSync(target, { recursive: true })
  fs.writeFileSync(scanner, `#!/usr/bin/env node
import fs from 'node:fs'
if (process.env.FAKE_SCANNER_ARGUMENTS_LOG) {
  fs.appendFileSync(process.env.FAKE_SCANNER_ARGUMENTS_LOG, JSON.stringify(process.argv.slice(2)) + '\\n')
}
const formatIndex = process.argv.indexOf('--format')
const format = formatIndex >= 0 ? process.argv[formatIndex + 1] : 'json'
switch (process.env.FAKE_SCANNER_MODE) {
  case 'exit':
    process.stderr.write('deliberate scanner failure')
    process.exit(7)
    break
  case 'signal':
    process.kill(process.pid, 'SIGKILL')
    break
  case 'panic':
    process.stderr.write('panic: runtime error: slice bounds out of range\\ngoroutine 30 [running]:')
    process.exit(2)
    break
  case 'malformed':
    process.stdout.write('{not-json')
    break
  case 'hang':
    setTimeout(() => {}, 10_000)
    break
  case 'findings':
    process.exitCode = 1
  default: {
    const padding = 'x'.repeat(Number(process.env.FAKE_SCANNER_PADDING ?? 2 * 1024 * 1024))
    const report = {
      tool: { name: 'Fake CryptoScan', version: '1.0.0' },
      findings: [], filesScanned: 0, skipped: { files: 0 }, linesScanned: 0,
      bytesScanned: 0, languageStats: {}, padding,
    }
    const cbom = { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, metadata: {}, components: [] }
    process.stdout.write(JSON.stringify(format === 'cbom' ? cbom : report))
  }
}
`, { mode: 0o755 })
})

beforeEach(() => {
  process.env.M2PQC_SCANNER_MAX_OUTPUT_BYTES = String(4 * 1024 * 1024)
  process.env.M2PQC_SCANNER_TIMEOUT_MS = '5000'
  process.env.FAKE_SCANNER_ARGUMENTS_LOG = argumentsLog
  delete process.env.FAKE_SCANNER_MODE
  delete process.env.FAKE_SCANNER_PADDING
})

after(() => {
  restoreEnvironment('M2PQC_SCANNER_MAX_OUTPUT_BYTES', savedEnvironment.maxOutput)
  restoreEnvironment('M2PQC_SCANNER_TIMEOUT_MS', savedEnvironment.timeout)
  restoreEnvironment('FAKE_SCANNER_MODE', savedEnvironment.mode)
  restoreEnvironment('FAKE_SCANNER_ARGUMENTS_LOG', savedEnvironment.argumentsLog)
  restoreEnvironment('FAKE_SCANNER_PADDING', savedEnvironment.padding)
  fs.rmSync(fixture, { recursive: true, force: true })
})

test('CLI streams multi-chunk scanner output and excludes the active artifact directory', async () => {
  const outDir = path.join(target, 'artifacts')
  const { stdout } = await execFileAsync(process.execPath, [
    path.join(root, 'dist/cli.js'), 'scan', target, '--out', outDir,
    '--scanner', scanner, '--fail-on', 'none',
  ], { env: process.env })
  assert.match(stdout, /CBOM: schema valid/)
  const invocations = fs.readFileSync(argumentsLog, 'utf8').trim().split('\n').map((line) => JSON.parse(line))
  assert.equal(invocations.length, 2)
  for (const args of invocations) {
    const excludeIndex = args.indexOf('--exclude')
    assert.ok(excludeIndex >= 0)
    const patterns = args[excludeIndex + 1].split(',')
    assert.ok(patterns.includes('artifacts'))
    assert.ok(patterns.includes('artifacts/**'))
  }
  assert.equal(JSON.parse(fs.readFileSync(path.join(outDir, 'report.json'), 'utf8')).assurance.cbomValid, true)
})

test('status 1 finding gate accepts structurally valid reports', async () => {
  process.env.FAKE_SCANNER_MODE = 'findings'
  const result = await scanProject(scanOptions(path.join(fixture, 'finding-gate-output')))
  assert.equal(result.report.assurance.cbomValid, true)
  assert.equal(result.report.tool.engines[0].name, 'Fake CryptoScan')
})

test('output limit failure is actionable instead of ENOBUFS', async () => {
  process.env.M2PQC_SCANNER_MAX_OUTPUT_BYTES = '1024'
  process.env.FAKE_SCANNER_PADDING = '2048'
  await assert.rejects(
    scanProject(scanOptions(path.join(fixture, 'limited-output'))),
    /CryptoScan output exceeded the 1 KiB safety limit/,
  )
})

test('nonzero scanner exits retain the diagnostic', async () => {
  process.env.FAKE_SCANNER_MODE = 'exit'
  await assert.rejects(
    scanProject(scanOptions(path.join(fixture, 'failed-output'))),
    /exited with status 7: deliberate scanner failure/,
  )
})

test('scanner signal termination is reported explicitly', async () => {
  process.env.FAKE_SCANNER_MODE = 'signal'
  await assert.rejects(
    scanProject(scanOptions(path.join(fixture, 'signal-output'))),
    /terminated by signal SIGKILL/,
  )
})

test('upstream panic diagnostics recommend the patched engine', async () => {
  process.env.FAKE_SCANNER_MODE = 'panic'
  await assert.rejects(
    scanProject(scanOptions(path.join(fixture, 'panic-output'))),
    (error) => {
      assert.match(error.message, /CryptoScan engine crashed: panic: runtime error/)
      assert.match(error.message, /Run npm run setup/)
      assert.doesNotMatch(error.message, /goroutine/)
      return true
    },
  )
})

test('malformed scanner JSON is distinguished from a process failure', async () => {
  process.env.FAKE_SCANNER_MODE = 'malformed'
  await assert.rejects(
    scanProject(scanOptions(path.join(fixture, 'malformed-output'))),
    /CryptoScan returned malformed JSON:/,
  )
})

test('scanner timeout terminates the child with a clear error', async () => {
  process.env.FAKE_SCANNER_MODE = 'hang'
  process.env.M2PQC_SCANNER_TIMEOUT_MS = '50'
  await assert.rejects(
    scanProject(scanOptions(path.join(fixture, 'timeout-output'))),
    /CryptoScan timed out after 50 ms/,
  )
})

test('missing scanner preserves setup guidance', async () => {
  await assert.rejects(
    scanProject({ target, outDir: path.join(fixture, 'missing-output'), scannerPath: path.join(fixture, 'missing-scanner') }),
    /CryptoScan was not found.*--scanner/,
  )
})

test('permission failures skip unreadable paths and disclose incomplete coverage', async () => {
  const permissionTarget = path.join(fixture, 'permission-target')
  const deniedDirectory = path.join(permissionTarget, '.Trash')
  const deniedFile = path.join(permissionTarget, 'denied.js')
  fs.mkdirSync(deniedDirectory, { recursive: true })
  fs.writeFileSync(deniedFile, 'const algorithm = "RSA"\n')

  const originalReaddir = fs.readdirSync
  const originalReadFile = fs.readFileSync
  mock.method(fs, 'readdirSync', (directory, ...args) => {
    if (path.resolve(String(directory)) === deniedDirectory) {
      throw Object.assign(new Error('operation not permitted'), { code: 'EPERM' })
    }
    return originalReaddir(directory, ...args)
  })
  mock.method(fs, 'readFileSync', (file, ...args) => {
    if (typeof file === 'string' && path.resolve(file) === deniedFile) {
      throw Object.assign(new Error('operation not permitted'), { code: 'EPERM' })
    }
    return originalReadFile(file, ...args)
  })

  let result
  try {
    result = await scanProject({
      target: permissionTarget,
      outDir: path.join(fixture, 'permission-output'),
      scannerPath: scanner,
      demo: true,
    })
  } finally {
    mock.restoreAll()
  }
  assert.equal(result.report.scan.filesSkipped, 2)
  assert.equal(result.report.assurance.cbomValid, true)
  const limitations = result.report.coverage.limitations.join('\n')
  assert.match(limitations, /2 path\(s\) were unreadable and skipped/)
  assert.match(limitations, /\.Trash/)
  assert.match(limitations, /denied\.js/)
})

test('scan target cannot also be the artifact output directory', async () => {
  await assert.rejects(
    scanProject(scanOptions(target)),
    /output directory must not be the scan target/,
  )
})
