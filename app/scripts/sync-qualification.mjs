import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const appRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const sourceDir = path.resolve(appRoot, '../toolkit/qualification/output')
const destinationDir = path.join(appRoot, 'public/qualification')
const files = ['nist-kat.json', 'interoperability.json', 'qualification-summary.json']
const forbiddenKeys = new Set([
  'privateKey', 'secretKey', 'sharedSecret', 'seed', 'sk', 'dk', 'd', 'z',
  'skSeed', 'skPrf', 'pkSeed', 'k', 'additionalRandomness',
])

function assertNoPrivateValues(value) {
  if (Array.isArray(value)) {
    value.forEach(assertNoPrivateValues)
    return
  }
  if (!value || typeof value !== 'object') return
  for (const [key, child] of Object.entries(value)) {
    assert.ok(!forbiddenKeys.has(key), `Qualification evidence contains forbidden field: ${key}`)
    assertNoPrivateValues(child)
  }
}

const reports = Object.fromEntries(files.map((name) => {
  const source = path.join(sourceDir, name)
  assert.ok(fs.statSync(source).isFile(), `${name} must be a regular file`)
  const value = JSON.parse(fs.readFileSync(source, 'utf8'))
  assertNoPrivateValues(value)
  return [name, value]
}))

const knownAnswer = reports['nist-kat.json']
const interoperability = reports['interoperability.json']
const summary = reports['qualification-summary.json']
assert.equal(knownAnswer.result, 'PASS')
assert.equal(interoperability.result, 'PASS')
assert.equal(summary.result, 'PASS')
assert.equal(knownAnswer.summary.total, 153)
assert.equal(knownAnswer.tests.length, 153)
assert.ok(knownAnswer.tests.every((test) => test.passed === true))
assert.equal(interoperability.summary.profiles, 8)
assert.equal(interoperability.summary.twoWayOperations, 16)
assert.equal(interoperability.tests.length, 8)
assert.ok(interoperability.tests.every((test) => test.passed === true))
assert.deepEqual(summary.knownAnswer, knownAnswer.summary)
assert.deepEqual(summary.interoperability, interoperability.summary)
assert.equal(summary.productionApproval, false)
assert.equal(summary.cmvpValidationClaim, 'none')
assert.equal(summary.hsmKeyCustodyClaim, 'none')

fs.mkdirSync(destinationDir, { recursive: true })
for (const name of files) {
  const destination = path.join(destinationDir, name)
  const temporary = `${destination}.${process.pid}.tmp`
  fs.writeFileSync(temporary, `${JSON.stringify(reports[name], null, 2)}\n`, { mode: 0o644, flag: 'wx' })
  fs.renameSync(temporary, destination)
}
console.log(`Synchronized ${files.length} validated, secret-free qualification artifacts.`)
