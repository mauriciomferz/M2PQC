#!/usr/bin/env node
import { readFile, writeFile, mkdir } from 'node:fs/promises'
import { resolve } from 'node:path'
import { runQualification } from './qualify.js'
import { qualifyPublicEndpoint } from './live-public-trust.js'
import { validateCertManagerYaml } from './cert-manager.js'

function argument(args: string[], name: string): string | undefined {
  const index = args.indexOf(name)
  return index >= 0 ? args[index + 1] : undefined
}

async function main(): Promise<void> {
  const [command = 'help', ...args] = process.argv.slice(2)
  if (command === 'qualify') {
    const out = argument(args, '--out') ?? 'qualification/output'
    const result = await runQualification(out, argument(args, '--live-target'))
    console.log(JSON.stringify({ localResult: result.localResult, summary: result.summaryPath }, null, 2))
    if (result.localResult !== 'PASS') process.exitCode = 1
    return
  }
  if (command === 'public-trust') {
    const target = argument(args, '--target')
    if (!target) throw new Error('PUBLIC_TRUST_TARGET_REQUIRED: use --target https://host[:port]')
    const result = await qualifyPublicEndpoint(target, { timeoutMs: Number(argument(args, '--timeout-ms') ?? 10_000) })
    const output = `${JSON.stringify(result, null, 2)}\n`
    const out = argument(args, '--out')
    if (out) {
      const path = resolve(out)
      await mkdir(resolve(path, '..'), { recursive: true, mode: 0o700 })
      await writeFile(path, output, { mode: 0o600 })
      console.log(path)
    } else console.log(output)
    if (result.lint.result !== 'PASS') process.exitCode = 1
    return
  }
  if (command === 'validate-cert-manager') {
    const file = argument(args, '--file')
    if (!file) throw new Error('CERT_MANAGER_FILE_REQUIRED: use --file profile.yaml')
    const result = validateCertManagerYaml(await readFile(resolve(file), 'utf8'))
    console.log(JSON.stringify(result, null, 2))
    return
  }
  console.log(`M2PQC PKI automation\n\nCommands:\n  qualify [--out qualification/output] [--live-target https://host]\n  public-trust --target https://host[:port] [--out report.json]\n  validate-cert-manager --file profile.yaml\n\nLive network access occurs only with an explicit live target.`)
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error))
  process.exitCode = 1
})
