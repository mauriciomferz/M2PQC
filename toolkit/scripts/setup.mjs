import { spawnSync } from 'node:child_process'
import path from 'node:path'
import fs from 'node:fs'

const root = path.resolve(new URL('..', import.meta.url).pathname)
const bin = path.join(root, 'bin')
const engine = path.join(root, 'engine', 'cryptoscan')
const executable = path.join(bin, process.platform === 'win32' ? 'cryptoscan.exe' : 'cryptoscan')

if (!fs.existsSync(path.join(engine, 'go.mod'))) {
  console.error('The vendored CryptoScan engine is missing. Reinstall the complete M2PQC toolkit package.')
  process.exit(1)
}

const go = spawnSync('go', ['version'], { encoding: 'utf8' })
if (go.error || go.status !== 0) {
  console.error('Go 1.23+ is required for the pinned local scanner setup. Install Go, then run npm run setup again.')
  process.exit(1)
}

fs.mkdirSync(bin, { recursive: true })
const result = spawnSync('go', [
  'build', '-trimpath', '-buildvcs=false',
  '-ldflags', '-X main.version=v1.4.0+m2pqc.unicode-context.1 -X main.commit=11f0e46 -X main.date=2026-12-31',
  '-o', executable, './cmd/cryptoscan',
], {
  cwd: engine,
  stdio: 'inherit',
})

if (result.error) throw result.error
if (result.status !== 0) process.exit(result.status ?? 1)
console.log(`Installed patched CryptoScan v1.4.0+m2pqc.unicode-context.1 at ${executable}`)
