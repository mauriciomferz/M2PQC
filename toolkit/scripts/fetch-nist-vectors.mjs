#!/usr/bin/env node
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const RELEASE = 'v1.1.0.42'
const COMMIT = '15c0f3deeefbfa8cb6cd32a99e1ca3b738c66bf0'
const ROOT = `https://raw.githubusercontent.com/usnistgov/ACVP-Server/${COMMIT}/gen-val/json-files`
const output = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../qualification/vectors/nist-acvp.json')
const checkOnly = process.argv.includes('--check')

const sources = [
  ['mlKemKeyGen', 'ML-KEM-keyGen-FIPS203', 'keyGen'],
  ['mlKemEncapDecap', 'ML-KEM-encapDecap-FIPS203', 'encapDecap'],
  ['mlDsaKeyGen', 'ML-DSA-keyGen-FIPS204', 'keyGen'],
  ['mlDsaSigVer', 'ML-DSA-sigVer-FIPS204', 'sigVer'],
  ['slhDsaKeyGen', 'SLH-DSA-keyGen-FIPS205', 'keyGen'],
  ['slhDsaSigVer', 'SLH-DSA-sigVer-FIPS205', 'sigVer'],
]

function digest(value) {
  return createHash('sha256').update(value).digest('hex')
}

function without(test, fields) {
  return Object.fromEntries(Object.entries(test).filter(([key]) => !fields.includes(key)))
}

function selectGroups(projection, mode) {
  if (mode === 'keyGen') {
    return projection.testGroups.map((group) => {
      assert.ok(group.tests.length > 0, `${projection.algorithm} ${group.tgId} has no cases`)
      return { ...group, tests: [without(group.tests[0], ['sk', 'dk'])] }
    })
  }
  if (mode === 'encapDecap') {
    return projection.testGroups.filter((group) =>
      group.function === 'encapsulation' || group.function === 'decapsulation')
  }
  if (mode === 'sigVer') {
    const groups = projection.testGroups.filter((group) =>
      group.signatureInterface === 'external' && group.preHash === 'pure')
    assert.ok(groups.length > 0, `${projection.algorithm} has no external pure verification groups`)
    return groups.map((group) => {
      const valid = group.tests.find((test) => test.testPassed === true)
      const invalid = group.tests.find((test) => test.testPassed === false)
      assert.ok(valid && invalid, `${projection.algorithm} ${group.parameterSet} lacks valid/invalid cases`)
      return {
        ...group,
        tests: [valid, invalid].map((test) => without(test, ['sk', 'additionalRandomness'])),
      }
    })
  }
  throw new Error(`Unsupported mode: ${mode}`)
}

const files = {}
for (const [key, directory, mode] of sources) {
  const sourceUrl = `${ROOT}/${directory}/internalProjection.json`
  process.stdout.write(`Fetching ${directory} ... `)
  const response = await fetch(sourceUrl, {
    redirect: 'error',
    signal: AbortSignal.timeout(120_000),
    headers: { 'user-agent': 'M2PQC-qualification-vector-fetcher/1.0' },
  })
  assert.equal(response.status, 200, `${sourceUrl}: HTTP ${response.status}`)
  const bytes = Buffer.from(await response.arrayBuffer())
  assert.ok(bytes.length <= 64 * 1024 * 1024, `${directory} exceeds the 64 MiB source limit`)
  const projection = JSON.parse(bytes.toString('utf8'))
  assert.equal(typeof projection.isSample, 'boolean', `${directory} must declare its sample status`)
  const testGroups = selectGroups(projection, mode)
  const selectedCases = testGroups.reduce((total, group) => total + group.tests.length, 0)
  files[key] = {
    sourceUrl,
    sourceSha256: digest(bytes),
    vsId: projection.vsId,
    algorithm: projection.algorithm,
    mode: projection.mode,
    revision: projection.revision,
    isSample: projection.isSample,
    testGroups,
    selectedCases,
  }
  console.log(`${selectedCases} case(s) selected`)
}

const bundle = {
  schemaVersion: '1.0',
  source: {
    name: 'NIST ACVP-Server',
    release: RELEASE,
    commit: COMMIT,
    repository: 'https://github.com/usnistgov/ACVP-Server',
    selection: 'All ML-KEM encapsulation/decapsulation cases (key-check groups excluded); first keyGen case per profile; first valid and invalid external pure sigVer case per profile.',
  },
  files,
  bundleSha256: digest(JSON.stringify(files)),
}
const serialized = `${JSON.stringify(bundle, null, 2)}\n`
if (checkOnly) {
  assert.equal(fs.readFileSync(output, 'utf8'), serialized, 'Pinned NIST vector bundle is not reproducible.')
  console.log(`Reproduced ${bundle.bundleSha256}`)
} else {
  fs.mkdirSync(path.dirname(output), { recursive: true })
  fs.writeFileSync(output, serialized, { encoding: 'utf8', mode: 0o600 })
  console.log(`Wrote ${path.relative(process.cwd(), output)} (${Buffer.byteLength(serialized)} bytes)`)
  console.log(`Bundle SHA-256: ${bundle.bundleSha256}`)
}
