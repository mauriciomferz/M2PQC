import { chromium } from '@playwright/test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const baseURL = 'http://127.0.0.1:7100/'
const outputDir = new URL('../verification/', import.meta.url).pathname
fs.mkdirSync(outputDir, { recursive: true })

const browser = await chromium.launch({ headless: true })
const report = { viewports: {}, interactions: {}, errors: [], notFound: [] }

async function openPage(width, height, route = '/') {
  const context = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: 1 })
  const page = await context.newPage()
  page.on('console', (message) => {
    if (message.type() === 'error') report.errors.push(`${width}px: ${message.text()}`)
  })
  page.on('response', (response) => {
    if (response.status() === 404) report.notFound.push(`${width}px: ${response.url()}`)
  })
  await page.goto(new URL(route, baseURL).toString(), { waitUntil: 'networkidle' })
  await page.evaluate(() => document.fonts.ready)
  return { context, page }
}

async function auditViewport(width, height, name, route = '/') {
  const { context, page } = await openPage(width, height, route)
  const metrics = await page.evaluate(() => {
    const overflowing = [...document.body.querySelectorAll('*')]
      .filter((element) => {
        const style = getComputedStyle(element)
        if (style.display === 'none' || style.visibility === 'hidden') return false
        const rect = element.getBoundingClientRect()
        return rect.width > 0 && (rect.right > window.innerWidth + 1 || rect.left < -1)
      })
      .map((element) => `${element.tagName.toLowerCase()}.${element.className}`)
      .slice(0, 15)

    const resources = performance.getEntriesByType('resource')
    return {
      clientWidth: document.documentElement.clientWidth,
      scrollWidth: document.documentElement.scrollWidth,
      overflowing,
      requestCount: resources.length,
      transferBytes: resources.reduce((sum, resource) => sum + (resource.transferSize || 0), 0),
    }
  })

  assert.equal(metrics.scrollWidth, metrics.clientWidth, `Horizontal overflow at ${width}px`)
  assert.deepEqual(metrics.overflowing, [], `Off-screen elements at ${width}px`)
  await page.screenshot({ path: `${outputDir}${name}-full.png`, fullPage: true, animations: 'disabled' })
  report.viewports[name] = metrics
  await context.close()
}

for (const [width, height, name] of [
  [375, 812, 'mobile-375'],
  [768, 1024, 'tablet-768'],
  [1024, 768, 'desktop-1024'],
  [1440, 1000, 'desktop-1440'],
]) {
  await auditViewport(width, height, name)
}

for (const [width, height, name] of [
  [375, 812, 'toolkit-mobile-375'],
  [768, 1024, 'toolkit-tablet-768'],
  [1024, 768, 'toolkit-desktop-1024'],
  [1440, 1000, 'toolkit-desktop-1440'],
]) {
  await auditViewport(width, height, name, '/toolkit')
}

// Desktop navigation, deployment switching, and readiness flow.
{
  const { context, page } = await openPage(1440, 1000)

  for (const hash of ['#approach', '#deployment', '#agility']) {
    await page.locator(`.desktop-nav a[href="${hash}"]`).click()
    await page.waitForTimeout(250)
    assert.equal(new URL(page.url()).hash, hash)
    assert.equal(await page.locator(hash).count(), 1)
  }

  await page.locator('.desktop-nav a[href="/toolkit#qualification"]').click()
  await page.waitForURL('**/toolkit#qualification')
  await page.locator('#qualification-title').waitFor()
  assert.match(await page.locator('#qualification').innerText(), /153\s+NIST cases passed/)
  await page.goBack({ waitUntil: 'networkidle' })
  report.interactions.qualificationDeepLink = 'Primary navigation opens the qualification evidence section directly.'

  await page.locator('.feature-link').click()
  await page.waitForURL('**/toolkit#token-vault')
  await page.locator('#token-vault-title').waitFor()
  assert.match(await page.locator('#token-vault').innerText(), /Ed25519 AND ML-DSA-65/)
  assert.match(await page.locator('#token-vault').innerText(), /4\s+Authenticated routes/)
  assert.match(await page.locator('#token-vault').innerText(), /Concurrent replays fail closed/)
  await page.goBack({ waitUntil: 'networkidle' })
  assert.match(await page.locator('.feature-stack .feature').first().innerText(), /Automatic rotation is not implemented/)
  report.interactions.tokenVaultDeepLink = 'Token evidence opens directly and the vault card discloses its rotation limit.'

  await page.locator('.header-cta').click()
  await page.waitForTimeout(250)
  assert.equal(new URL(page.url()).hash, '#readiness')

  await page.locator('.hero .button-primary').click()
  await page.waitForTimeout(250)
  assert.equal(new URL(page.url()).hash, '#readiness')

  await page.locator('.hero .text-link').click()
  await page.waitForTimeout(250)
  assert.equal(new URL(page.url()).hash, '#approach')

  for (const link of await page.locator('.footer-nav a').all()) {
    const href = await link.getAttribute('href')
    const target = new URL(href, baseURL)
    await link.click()
    await page.waitForTimeout(180)
    if (href.startsWith('#')) {
      assert.equal(new URL(page.url()).hash, href)
    } else {
      assert.equal(new URL(page.url()).pathname, target.pathname)
      assert.equal(new URL(page.url()).hash, target.hash)
      if (target.hash) assert.equal(await page.locator(target.hash).count(), 1)
      await page.goBack({ waitUntil: 'networkidle' })
    }
  }

  for (const [name, boundary] of [
    ['SaaS', 'M2PQC MANAGED ENVIRONMENT'],
    ['On-premises', 'YOUR INFRASTRUCTURE'],
    ['Private cloud', 'YOUR PRIVATE CLOUD'],
  ]) {
    await page.locator('.deployment-option').filter({ hasText: name }).click()
    assert.equal(await page.locator('.deployment-option').filter({ hasText: name }).getAttribute('aria-pressed'), 'true')
    await page.locator('.architecture-boundary').filter({ hasText: boundary }).waitFor()
  }
  report.interactions.deployment = 'All three deployment models update the architecture and selected state.'

  await page.locator('.readiness-actions button[type="submit"]').click()
  assert.equal(await page.locator('.readiness-result').count(), 0)
  assert.ok(await page.locator('.readiness-form input:invalid').count() > 0)

  await page.getByLabel('Private cloud', { exact: true }).check()
  await page.getByLabel('In a KMS', { exact: true }).check()
  await page.getByLabel('Starting now', { exact: true }).check()
  await page.locator('.readiness-actions button[type="submit"]').click()
  await page.locator('.readiness-result').waitFor()
  assert.equal(await page.locator('.readiness-result li').count(), 3)
  assert.match(await page.locator('.readiness-result').innerText(), /Review your KMS policies/)
  await page.locator('#readiness').screenshot({ path: `${outputDir}readiness-result.png`, animations: 'disabled' })
  report.interactions.readiness = 'Native validation blocks empty submission; complete answers produce three tailored steps.'

  await page.locator('.readiness-actions button[type="reset"]').click()
  assert.equal(await page.locator('.readiness-result').count(), 0)
  assert.equal(await page.locator('.readiness-form input:checked').count(), 0)
  report.interactions.reset = 'Reset clears every answer and removes the result.'

  await context.close()
}

// Mobile menu and navigation.
{
  const { context, page } = await openPage(375, 812)
  const toggle = page.locator('.menu-toggle')
  await toggle.click()
  assert.equal(await toggle.getAttribute('aria-expanded'), 'true')
  await page.locator('#mobile-navigation').waitFor()
  await page.screenshot({ path: `${outputDir}mobile-menu.png`, animations: 'disabled' })

  await page.keyboard.press('Escape')
  assert.equal(await toggle.getAttribute('aria-expanded'), 'false')
  assert.equal(await page.locator('#mobile-navigation').count(), 0)

  await toggle.click()
  await page.locator('#mobile-navigation a[href="#deployment"]').click()
  await page.waitForTimeout(250)
  assert.equal(new URL(page.url()).hash, '#deployment')
  assert.equal(await page.locator('#mobile-navigation').count(), 0)

  await toggle.click()
  await page.locator('#mobile-navigation a[href="#readiness"]').click()
  await page.waitForTimeout(250)
  assert.equal(new URL(page.url()).hash, '#readiness')
  report.interactions.mobile = 'Menu opens, closes with Escape, and navigates while closing after selection.'

  await toggle.click()
  await page.locator('#mobile-navigation a[href="/toolkit#qualification"]').click()
  await page.waitForURL('**/toolkit#qualification')
  await page.locator('#report-title').waitFor()
  assert.equal(new URL(page.url()).pathname, '/toolkit')
  assert.equal(new URL(page.url()).hash, '#qualification')
  assert.equal(await page.locator('#qualification-title').count(), 1)
  report.interactions.mobileToolkit = 'Mobile navigation opens the toolkit qualification evidence and report viewer.'

  await context.close()
}

// Toolkit navigation, filtering, evidence, local imports, and real downloads.
{
  const { context, page } = await openPage(1440, 1000)
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: 'http://127.0.0.1:7100' })
  await page.locator('.desktop-nav a[href="/toolkit"]').click()
  await page.waitForURL('**/toolkit')
  await page.locator('#report-title').waitFor()
  assert.equal(await page.locator('#report-title').innerText(), 'payments-demo')
  assert.equal(await page.locator('.finding-item').count(), 21)
  report.interactions.toolkitNavigation = 'Desktop navigation opens the real synthetic scan report.'

  assert.match(await page.locator('#qualification').innerText(), /153\s+NIST cases passed/)
  assert.match(await page.locator('#qualification').innerText(), /16\s+Two-way operations/)
  assert.match(await page.locator('#qualification').innerText(), /Node\.js 26\.15\.1 LTS · OpenSSL 3\.5\.10/)
  await page.locator('.qualification-scope summary').click()
  assert.equal(await page.locator('.qualification-scope details li').count(), 5)
  assert.match(await page.locator('.qualification-scope details').innerText(), /deterministic encapsulation is not claimed/)
  await page.locator('.qualification-scope summary').click()
  await page.getByRole('button', { name: 'Copy qualification command' }).click()
  await page.locator('.qualification-copy-state').filter({ hasText: 'Qualification command copied.' }).waitFor()

  for (const text of ['NIST known-answer results', 'Interoperability results', 'Combined summary']) {
    const downloadEvent = page.waitForEvent('download')
    await page.locator('.qualification-downloads a').filter({ hasText: text }).click()
    const download = await downloadEvent
    assert.match(download.suggestedFilename(), /\.json$/)
    assert.equal(await download.failure(), null)
    const downloaded = JSON.parse(fs.readFileSync(await download.path(), 'utf8'))
    assert.equal(downloaded.result, 'PASS')
  }
  await page.locator('#qualification').screenshot({ path: `${outputDir}qualification-evidence.png`, animations: 'disabled' })
  report.interactions.qualificationEvidence = 'Scope disclosure, command copying, and all three passing JSON evidence downloads work.'

  assert.match(await page.locator('#token-vault').innerText(), /both signatures|two signatures/i)
  await page.locator('.token-vault-details summary').click()
  assert.equal(await page.locator('.token-vault-details details li').count(), 4)
  assert.match(await page.locator('.token-vault-details details').innerText(), /not hardware-sealed PQC custody/)
  await page.locator('.token-vault-details summary').click()
  await page.getByRole('button', { name: 'Copy HTTP token flow' }).click()
  await page.locator('.token-vault-copy-state').filter({ hasText: 'HTTP token flow copied.' }).waitFor()
  const copiedVaultCommands = await page.evaluate(() => navigator.clipboard.readText())
  assert.match(copiedVaultCommands, /\/v1\/pqc-tokens/)
  assert.match(copiedVaultCommands, /\/v1\/pqc-tokens\/verify/)
  await page.locator('#token-vault').screenshot({ path: `${outputDir}token-vault-evidence.png`, animations: 'disabled' })
  report.interactions.tokenVaultEvidence = 'Custody limits, test results, deep links, and copyable issue/verify commands work.'

  await page.locator('.risk-lane').filter({ hasText: 'Migrate trust' }).click()
  assert.equal(await page.locator('.finding-item').count(), 4)
  assert.equal(await page.locator('.risk-lane').filter({ hasText: 'Migrate trust' }).getAttribute('aria-pressed'), 'true')
  await page.getByRole('button', { name: 'Clear', exact: true }).click()
  await page.getByLabel('Filter by severity').selectOption('critical')
  const demoReport = JSON.parse(fs.readFileSync(new URL('../public/demo/report.json', import.meta.url), 'utf8'))
  assert.equal(await page.locator('.finding-item').count(), demoReport.summary.bySeverity.critical)
  await page.getByRole('button', { name: 'Clear', exact: true }).click()

  const search = page.getByLabel('Search findings')
  await search.fill('@noble/curves')
  assert.equal(await page.locator('.finding-item').count(), 1)
  assert.match(await page.locator('.finding-item').innerText(), /2\.5\.2|@noble\/curves/)
  await search.fill('M2-SECRET-001')
  assert.equal(await page.locator('.finding-item').count(), 2)
  await page.locator('.finding-row').first().click()
  assert.equal(await page.locator('.finding-row').first().getAttribute('aria-expanded'), 'true')
  assert.match(await page.locator('.finding-details').innerText(), /Revoke or rotate the credential/)
  assert.match(await page.locator('.evidence-block code').innerText(), /\[REDACTED\]/)
  assert.doesNotMatch(await page.locator('body').innerText(), /M2PQC_DEMO_FAKE_NOT_USABLE|PAYMENT_API_KEY=sk_/)
  await page.locator('.findings-section').screenshot({ path: `${outputDir}toolkit-expanded.png`, animations: 'disabled' })
  report.interactions.toolkitFiltering = 'Work queues, severity filters, search, evidence expansion, and redaction all work.'

  await search.fill('')
  await page.locator('.finding-row').first().click()
  const jsonDownloadEvent = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Download current JSON' }).click()
  const jsonDownload = await jsonDownloadEvent
  assert.match(jsonDownload.suggestedFilename(), /payments-demo-report\.json$/)
  const jsonPath = await jsonDownload.path()
  const downloadedReport = JSON.parse(fs.readFileSync(jsonPath, 'utf8'))
  assert.equal(downloadedReport.summary.totalFindings, 21)
  assert.equal(downloadedReport.assurance.redactionVerified, true)

  for (const [text, extension] of [['CBOM', '.json'], ['SARIF', '.sarif'], ['Remediation', '.md']]) {
    const downloadEvent = page.waitForEvent('download')
    await page.locator('.artifact-downloads a').filter({ hasText: text }).click()
    const download = await downloadEvent
    assert.match(download.suggestedFilename(), new RegExp(`\\${extension}$`))
    assert.equal(await download.failure(), null)
  }
  report.interactions.toolkitDownloads = 'Current JSON and all three demo companion artifacts download successfully.'

  await page.getByRole('button', { name: 'Copy scan command' }).click()
  await page.locator('.toolkit-notice').filter({ hasText: 'Scan command copied.' }).waitFor()
  await page.getByRole('button', { name: 'Dismiss notification' }).click()
  await page.locator('.coverage-panel summary').click()
  assert.equal(await page.locator('.coverage-panel details li').count(), 6)
  await page.getByRole('tab', { name: /^Resolved/ }).click()
  assert.match(await page.locator('.findings-empty').innerText(), /No baseline comparison yet/)
  await page.getByRole('tab', { name: /^Active/ }).click()

  await page.locator('#report-upload').setInputFiles({
    name: 'invalid.json', mimeType: 'application/json', buffer: Buffer.from('{not-json'),
  })
  await page.getByRole('alert').filter({ hasText: 'This file is not valid JSON.' }).waitFor()

  const uploaded = structuredClone(demoReport)
  uploaded.context.service = 'Uploaded local service'
  await page.locator('#report-upload').setInputFiles({
    name: 'local-report.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(uploaded)),
  })
  await page.locator('#report-title').filter({ hasText: 'Uploaded local service' }).waitFor()
  assert.match(await page.locator('.toolkit-notice').innerText(), /Nothing was uploaded/)
  assert.equal(await page.locator('.artifact-downloads a').count(), 0)
  assert.match(await page.locator('.artifact-downloads').innerText(), /uploaded report remains available as JSON/)
  await page.getByRole('button', { name: 'Return to synthetic demo' }).click()
  await page.locator('#report-title').filter({ hasText: 'payments-demo' }).waitFor()
  assert.equal(await page.locator('.artifact-downloads a').count(), 3)
  report.interactions.toolkitUpload = 'Invalid JSON is rejected; valid reports load locally; demo restoration is functional.'

  await context.close()
}

// Toolkit finding controls remain usable on a narrow viewport.
{
  const { context, page } = await openPage(375, 812, '/toolkit')
  await page.locator('#report-title').waitFor()
  await page.getByLabel('Filter by quantum risk').selectOption('VULNERABLE')
  assert.equal(await page.locator('.finding-item').count(), 4)
  await page.locator('.finding-row').first().focus()
  await page.keyboard.press('Enter')
  assert.equal(await page.locator('.finding-row').first().getAttribute('aria-expanded'), 'true')
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 375)
  await page.locator('.finding-item').first().screenshot({ path: `${outputDir}toolkit-mobile-expanded.png`, animations: 'disabled' })
  report.interactions.toolkitMobile = 'Mobile filters and keyboard-operated finding details work without overflow.'
  await context.close()
}

await browser.close()
assert.deepEqual(report.errors, [], 'Browser console errors detected')
assert.deepEqual(report.notFound, [], '404 responses detected')
console.log(JSON.stringify(report, null, 2))
