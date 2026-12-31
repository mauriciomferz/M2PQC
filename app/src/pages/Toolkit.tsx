import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  ArrowLeft,
  ArrowRight,
  Check,
  ChevronDown,
  Clipboard,
  Download,
  ExternalLink,
  FileJson,
  KeyRound,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Upload,
  X,
} from 'lucide-react'
import { isScanReport, type Finding, type QuantumRisk, type ScanReport, type Severity } from '../types/report'
import { QualificationEvidence } from '../sections/QualificationEvidence'
import { TokenVaultEvidence } from '../sections/TokenVaultEvidence'
import '../toolkit.css'

const severities: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
const quantumRisks: QuantumRisk[] = ['VULNERABLE', 'PARTIAL', 'UNKNOWN', 'NOT_APPLICABLE', 'HYBRID', 'SAFE']
const scanCommand = 'node dist/cli.js scan /path/to/project --out m2pqc-results'

function formatDate(value: string) {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : new Intl.DateTimeFormat('en', {
    dateStyle: 'medium', timeStyle: 'short',
  }).format(date)
}

function riskLabel(risk: string) {
  return ({
    VULNERABLE: 'Quantum vulnerable',
    PARTIAL: 'Partial exposure',
    SAFE: 'Quantum safe',
    HYBRID: 'Hybrid',
    UNKNOWN: 'Needs review',
    NOT_APPLICABLE: 'Classical security',
  } as Record<string, string>)[risk] ?? risk
}

function laneCounts(findings: Finding[]) {
  const containment = findings.filter((finding) => finding.kind === 'secret'
    || (finding.severity === 'critical' && finding.quantumRisk === 'NOT_APPLICABLE'))
  const classical = findings.filter((finding) => finding.quantumRisk === 'NOT_APPLICABLE'
    && finding.kind !== 'secret' && !containment.includes(finding))
  const migration = findings.filter((finding) => finding.quantumRisk === 'VULNERABLE' && finding.kind !== 'secret')
  const safe = findings.filter((finding) => finding.quantumRisk === 'SAFE')
  const review = findings.filter((finding) => !containment.includes(finding) && !classical.includes(finding)
    && !migration.includes(finding) && !safe.includes(finding))
  return { containment, classical, migration, review, safe }
}

function downloadCurrentReport(report: ScanReport) {
  const blob = new Blob([`${JSON.stringify(report, null, 2)}\n`], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = `${report.context.service.toLowerCase().replace(/[^a-z0-9]+/g, '-') || 'm2pqc'}-report.json`
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}

function FindingItem({ finding, expanded, onToggle }: {
  finding: Finding
  expanded: boolean
  onToggle: () => void
}) {
  const detailsId = `details-${finding.id}`
  return (
    <li className="finding-item">
      <button
        className="finding-row"
        type="button"
        aria-expanded={expanded}
        aria-controls={detailsId}
        onClick={onToggle}
      >
        <span className={`severity-badge severity-${finding.severity}`}>{finding.severity}</span>
        <span className="finding-priority"><strong>{finding.priority}</strong><small>/ 100</small></span>
        <span className="finding-main">
          <span className="finding-title-line">
            <strong>{finding.title}</strong>
            {finding.status === 'new' && <span className="new-badge">New</span>}
          </span>
          <span className="finding-location">{finding.file}:{finding.line}</span>
          <span className="finding-mobile-meta">{finding.environment} · {finding.owner}</span>
        </span>
        <span className="finding-context">
          <span>{riskLabel(finding.quantumRisk)}</span>
          <small>{finding.environment} · {finding.criticality} criticality</small>
        </span>
        <span className="finding-owner">{finding.owner}</span>
        <ChevronDown className={expanded ? 'finding-chevron is-open' : 'finding-chevron'} size={19} aria-hidden="true" />
      </button>

      {expanded && (
        <div className="finding-details" id={detailsId}>
          <div className="finding-explanation">
            <p>{finding.description}</p>
            <div className="finding-action">
              <span>Required action</span>
              <p>{finding.remediation}</p>
            </div>
            <dl className="finding-facts">
              <div><dt>Rule</dt><dd>{finding.ruleId}</dd></div>
              <div><dt>Source</dt><dd>{finding.source === 'm2pqc' ? 'M2PQC supplemental' : 'CryptoScan'}</dd></div>
              <div><dt>Confidence</dt><dd>{finding.confidence.toLowerCase()}</dd></div>
              <div><dt>Algorithm</dt><dd>{finding.algorithm ?? 'Not specified'}</dd></div>
              <div><dt>Owner</dt><dd>{finding.owner}</dd></div>
              <div><dt>Location</dt><dd>{finding.file}:{finding.line}:{finding.column}</dd></div>
            </dl>
            {finding.references.length > 0 && (
              <div className="finding-references">
                {finding.references.map((reference) => (
                  <a key={reference} href={reference} target="_blank" rel="noreferrer">
                    Standard reference <ExternalLink size={13} aria-hidden="true" />
                  </a>
                ))}
              </div>
            )}
          </div>
          <div className="evidence-block">
            <span><ShieldCheck size={14} aria-hidden="true" /> Redacted evidence</span>
            <code>{finding.evidence || 'No source snippet retained.'}</code>
            <small>Credential values and private-key material are omitted.</small>
          </div>
        </div>
      )}
    </li>
  )
}

export default function Toolkit() {
  const [report, setReport] = useState<ScanReport | null>(null)
  const [source, setSource] = useState<'demo' | 'upload'>('demo')
  const [sourceName, setSourceName] = useState('Synthetic demo')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [query, setQuery] = useState('')
  const [severity, setSeverity] = useState('all')
  const [risk, setRisk] = useState('all')
  const [environment, setEnvironment] = useState('all')
  const [lane, setLane] = useState('all')
  const [tab, setTab] = useState<'active' | 'resolved'>('active')
  const [expanded, setExpanded] = useState<Set<string>>(new Set())
  const fileInput = useRef<HTMLInputElement>(null)

  const clearView = useCallback(() => {
    setQuery('')
    setSeverity('all')
    setRisk('all')
    setEnvironment('all')
    setLane('all')
    setTab('active')
    setExpanded(new Set())
  }, [])

  const loadDemo = useCallback(async (signal?: AbortSignal) => {
    setLoading(true)
    setError('')
    setNotice('')
    try {
      const response = await fetch('/demo/report.json', { signal })
      if (!response.ok) throw new Error(`Demo report could not be loaded (${response.status}).`)
      const value: unknown = await response.json()
      if (!isScanReport(value)) throw new Error('The demo report does not match M2PQC schema 1.0.')
      setReport(value)
      setSource('demo')
      setSourceName('Synthetic demo')
      clearView()
    } catch (reason) {
      if (reason instanceof DOMException && reason.name === 'AbortError') return
      setError(reason instanceof Error ? reason.message : 'The demo report could not be loaded.')
    } finally {
      if (!signal?.aborted) setLoading(false)
    }
  }, [clearView])

  useEffect(() => {
    const controller = new AbortController()
    void loadDemo(controller.signal)
    return () => controller.abort()
  }, [loadDemo])

  useEffect(() => {
    if (!['#qualification', '#token-vault'].includes(window.location.hash)) return
    const targetId = window.location.hash.slice(1)
    const frame = requestAnimationFrame(() => {
      document.getElementById(targetId)?.scrollIntoView({ block: 'start' })
    })
    return () => cancelAnimationFrame(frame)
  }, [])

  const uploadReport = async (file?: File) => {
    if (!file) return
    setError('')
    setNotice('')
    if (file.size > 10 * 1024 * 1024) {
      setError('Choose a report smaller than 10 MB.')
      return
    }
    setLoading(true)
    try {
      const value: unknown = JSON.parse(await file.text())
      if (!isScanReport(value)) throw new Error('Choose an M2PQC report.json using schema 1.0.')
      setReport(value)
      setSource('upload')
      setSourceName(file.name)
      clearView()
      setNotice(`${file.name} loaded locally. Nothing was uploaded.`)
    } catch (reason) {
      setError(reason instanceof SyntaxError ? 'This file is not valid JSON.' : reason instanceof Error ? reason.message : 'The report could not be read.')
    } finally {
      setLoading(false)
    }
  }

  const findings = useMemo(() => {
    if (!report) return []
    const sourceFindings = tab === 'active' ? report.findings : report.resolved
    const search = query.trim().toLowerCase()
    const lanes = laneCounts(sourceFindings)
    const laneFindings = lane === 'all' ? sourceFindings : lanes[lane as keyof typeof lanes]
    return laneFindings.filter((finding) => {
      if (severity !== 'all' && finding.severity !== severity) return false
      if (risk !== 'all' && finding.quantumRisk !== risk) return false
      if (environment !== 'all' && finding.environment !== environment) return false
      if (!search) return true
      return [finding.title, finding.file, finding.owner, finding.algorithm, finding.ruleId, finding.category]
        .filter(Boolean).join(' ').toLowerCase().includes(search)
    })
  }, [report, tab, query, severity, risk, environment, lane])

  const copyCommand = async () => {
    try {
      await navigator.clipboard.writeText(scanCommand)
      setNotice('Scan command copied.')
      setError('')
    } catch {
      setError('Clipboard access is unavailable. Select the command and copy it manually.')
    }
  }

  const filtersActive = query || severity !== 'all' || risk !== 'all' || environment !== 'all' || lane !== 'all'
  const resetFilters = () => {
    setQuery('')
    setSeverity('all')
    setRisk('all')
    setEnvironment('all')
    setLane('all')
  }

  return (
    <div className="toolkit-page">
      <a className="skip-link" href="#toolkit-main">Skip to report</a>
      <header className="toolkit-header">
        <div className="toolkit-header-inner">
          <a className="brand" href="/" aria-label="M2PQC home">
            <span className="brand-mark" aria-hidden="true"><span /></span>
            <span>M2PQC</span>
          </a>
          <span className="toolkit-product">Exposure Toolkit</span>
          <div className="toolkit-header-actions">
            <span className="local-badge"><ShieldCheck size={14} aria-hidden="true" /> Local only</span>
            <a className="toolkit-back" href="/"><ArrowLeft size={16} aria-hidden="true" /> Home</a>
          </div>
        </div>
      </header>

      <main id="toolkit-main">
        <section className="toolkit-intro">
          <div className="toolkit-shell toolkit-intro-grid">
            <div>
              <p className="section-label">FROM DISCOVERY TO AN OWNED PLAN</p>
              <h1>Know what to fix <em>before</em> you migrate.</h1>
              <p>Explore source-discovered cryptographic exposure by business context—not just algorithm name. Contain credentials, fix classical weaknesses, and sequence quantum-safe migration.</p>
            </div>
            <div className="toolkit-import-panel">
              <div className="toolkit-import-icon"><FileJson size={26} strokeWidth={1.5} aria-hidden="true" /></div>
              <div>
                <h2>Open a scan report</h2>
                <p>Your JSON is read in this browser and never sent anywhere.</p>
              </div>
              <input
                ref={fileInput}
                className="visually-hidden"
                id="report-upload"
                type="file"
                accept="application/json,.json"
                onChange={(event) => {
                  void uploadReport(event.target.files?.[0])
                  event.target.value = ''
                }}
              />
              <button className="button button-primary" type="button" onClick={() => fileInput.current?.click()}>
                <Upload size={17} aria-hidden="true" /> Import report.json
              </button>
              {source === 'upload' && (
                <button className="load-demo-button" type="button" onClick={() => void loadDemo()}>Return to synthetic demo</button>
              )}
            </div>
          </div>
        </section>

        <div className="toolkit-shell">
          <QualificationEvidence />
          <TokenVaultEvidence />
        </div>

        <div className="toolkit-shell">
          {error && <div className="toolkit-message toolkit-error" role="alert"><ShieldAlert size={19} aria-hidden="true" /><span>{error}</span>{!report && <button type="button" onClick={() => void loadDemo()}>Retry demo</button>}</div>}
          {notice && <div className="toolkit-message toolkit-notice" role="status"><Check size={18} aria-hidden="true" /><span>{notice}</span><button type="button" aria-label="Dismiss notification" onClick={() => setNotice('')}><X size={17} /></button></div>}

          {loading && !report ? (
            <div className="report-loading" role="status"><span className="loading-mark" aria-hidden="true" />Loading the synthetic exposure report…</div>
          ) : report ? (
            <>
              <section className="report-overview" aria-labelledby="report-title">
                <div className="report-heading">
                  <div>
                    <div className="report-source-line">
                      <span className="status-dot" />
                      {source === 'demo' ? 'SYNTHETIC DEMONSTRATION' : 'LOCAL REPORT'}
                      <span aria-hidden="true">/</span>
                      <span>{sourceName}</span>
                    </div>
                    <h2 id="report-title">{report.context.service}</h2>
                    <p>Scanned {formatDate(report.scan.completedAt)} · {report.context.environment} · {report.context.criticality} criticality{report.context.dataLifetimeYears !== undefined ? ` · ${report.context.dataLifetimeYears}-year data lifetime` : ''}</p>
                  </div>
                  <button className="button button-quiet button-small" type="button" onClick={() => downloadCurrentReport(report)}>
                    <Download size={16} aria-hidden="true" /> Download current JSON
                  </button>
                </div>

                <div className="assurance-row" aria-label="Report assurance">
                  <span className={report.assurance.cbomValid ? 'assurance-pass' : 'assurance-fail'}>
                    {report.assurance.cbomValid ? <Check size={15} /> : <ShieldAlert size={15} />}
                    {report.assurance.cbomSchema} {report.assurance.cbomValid ? 'valid' : 'invalid'}
                  </span>
                  <span className={report.assurance.redactionVerified ? 'assurance-pass' : 'assurance-fail'}>
                    {report.assurance.redactionVerified ? <Check size={15} /> : <ShieldAlert size={15} />}
                    Redaction {report.assurance.redactionVerified ? 'verified' : 'not verified'}
                  </span>
                  <span>{report.scan.filesScanned} engine files · {report.scan.supplementalFilesScanned} supplemental files</span>
                  <span>{report.tool.engines.map((engine) => `${engine.name} ${engine.version}`).join(' · ')}</span>
                </div>

                <div className="metric-grid">
                  <div className="metric"><span>Total findings</span><strong>{report.summary.totalFindings}</strong><small>{report.summary.newFindings} new against baseline</small></div>
                  <div className="metric metric-urgent"><span>Critical + high</span><strong>{report.summary.bySeverity.critical + report.summary.bySeverity.high}</strong><small>{report.summary.productionFindings} production findings</small></div>
                  <div className="metric"><span>Quantum vulnerable</span><strong>{report.summary.byQuantumRisk.VULNERABLE ?? 0}</strong><small>{report.summary.uniqueAlgorithms} unique algorithms</small></div>
                  <div className="metric metric-secret"><span>Credential exposure</span><strong>{report.summary.exposedSecrets}</strong><small>Rotate before migration</small></div>
                </div>

                {source === 'demo' && (
                  <p className="demo-disclosure"><ShieldAlert size={16} aria-hidden="true" /> This is a real scan of an intentionally vulnerable synthetic app. Its credentials are fake; no live service was tested.</p>
                )}
              </section>

              <section className="risk-lanes" aria-labelledby="risk-lanes-title">
                <div className="section-title-row">
                  <div><p className="section-label">WORK QUEUES</p><h2 id="risk-lanes-title">Act in the right order.</h2></div>
                  <p>Algorithm risk alone is not a migration plan. Start with exposure, then protect long-lived trust.</p>
                </div>
                <div className="risk-lane-grid">
                  {[
                    { id: 'containment', number: '01', title: 'Contain now', description: 'Exposed credentials and immediate security failures.', items: laneCounts(report.findings).containment, className: 'lane-critical' },
                    { id: 'classical', number: '02', title: 'Fix classical', description: 'Weak modes, hashes, and unsafe configuration.', items: laneCounts(report.findings).classical, className: 'lane-classical' },
                    { id: 'migration', number: '03', title: 'Migrate trust', description: 'Quantum-vulnerable signatures and key establishment.', items: laneCounts(report.findings).migration, className: 'lane-migration' },
                    { id: 'review', number: '04', title: 'Review context', description: 'Dependencies, transport, and unresolved exposure.', items: laneCounts(report.findings).review, className: 'lane-review' },
                    { id: 'safe', number: '05', title: 'Maintain safe', description: 'Quantum-safe assets to preserve and validate.', items: laneCounts(report.findings).safe, className: 'lane-safe' },
                  ].map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      className={`risk-lane ${item.className} ${lane === item.id ? 'is-selected' : ''}`}
                      aria-pressed={lane === item.id}
                      onClick={() => {
                        setLane(lane === item.id ? 'all' : item.id)
                        setTab('active')
                        document.getElementById('findings-title')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
                      }}
                    >
                      <span className="lane-number">{item.number}</span>
                      <strong>{item.title}</strong>
                      <span>{item.description}</span>
                      <span className="lane-count">{item.items.length}<ArrowRight size={16} aria-hidden="true" /></span>
                    </button>
                  ))}
                </div>
              </section>

              <section className="findings-section" aria-labelledby="findings-title">
                <div className="section-title-row findings-title-row">
                  <div><p className="section-label">REDACTED EVIDENCE</p><h2 id="findings-title">Findings, with an owner.</h2></div>
                  <div className="finding-tabs" role="tablist" aria-label="Finding status">
                    <button type="button" role="tab" aria-selected={tab === 'active'} onClick={() => { setTab('active'); setLane('all') }}>Active <span>{report.findings.length}</span></button>
                    <button type="button" role="tab" aria-selected={tab === 'resolved'} onClick={() => { setTab('resolved'); setLane('all') }}>Resolved <span>{report.resolved.length}</span></button>
                  </div>
                </div>

                <div className="finding-filters">
                  <label className="search-field">
                    <span className="visually-hidden">Search findings</span>
                    <Search size={17} aria-hidden="true" />
                    <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search file, rule, owner, algorithm…" type="search" />
                  </label>
                  <label><span className="visually-hidden">Filter by severity</span><select aria-label="Filter by severity" value={severity} onChange={(event) => setSeverity(event.target.value)}><option value="all">All severities</option>{severities.map((value) => <option key={value} value={value}>{value[0].toUpperCase() + value.slice(1)}</option>)}</select></label>
                  <label><span className="visually-hidden">Filter by quantum risk</span><select aria-label="Filter by quantum risk" value={risk} onChange={(event) => setRisk(event.target.value)}><option value="all">All quantum states</option>{quantumRisks.map((value) => <option key={value} value={value}>{riskLabel(value)}</option>)}</select></label>
                  <label><span className="visually-hidden">Filter by environment</span><select aria-label="Filter by environment" value={environment} onChange={(event) => setEnvironment(event.target.value)}><option value="all">All environments</option><option value="production">Production</option><option value="nonprod">Non-production</option><option value="test">Test</option><option value="unknown">Unknown</option></select></label>
                  {filtersActive && <button className="clear-filters" type="button" onClick={resetFilters}><X size={15} aria-hidden="true" /> Clear</button>}
                </div>

                <div className="finding-results-meta" aria-live="polite">
                  <span>{findings.length} {tab} finding{findings.length === 1 ? '' : 's'}</span>
                  {lane !== 'all' && <span>Work queue: {lane}</span>}
                  <span>Select a finding for evidence and remediation</span>
                </div>

                <div className="finding-table-head" aria-hidden="true"><span>Severity</span><span>Priority</span><span>Finding / location</span><span>Quantum state / context</span><span>Owner</span><span /></div>
                {findings.length ? (
                  <ul className="finding-list">
                    {findings.map((finding) => (
                      <FindingItem key={finding.id} finding={finding} expanded={expanded.has(finding.id)} onToggle={() => {
                        setExpanded((current) => {
                          const next = new Set(current)
                          if (next.has(finding.id)) next.delete(finding.id)
                          else next.add(finding.id)
                          return next
                        })
                      }} />
                    ))}
                  </ul>
                ) : (
                  <div className="findings-empty">
                    <Search size={26} strokeWidth={1.5} aria-hidden="true" />
                    <h3>{tab === 'resolved' && report.resolved.length === 0 ? 'No baseline comparison yet.' : 'No findings match this view.'}</h3>
                    <p>{tab === 'resolved' && report.resolved.length === 0 ? 'Pass a previous report with --baseline to track resolved work.' : 'Clear the filters or search for a different file, rule, or owner.'}</p>
                    {filtersActive && <button className="button button-quiet button-small" type="button" onClick={resetFilters}>Clear filters</button>}
                  </div>
                )}
              </section>

              <section className="toolkit-bottom-grid">
                <div className="cli-panel">
                  <div className="cli-heading"><Terminal size={23} strokeWidth={1.5} aria-hidden="true" /><div><p className="section-label section-label-dark">RUN THE SCANNER LOCALLY</p><h2>From source tree to CI evidence.</h2></div></div>
                  <p>The viewer explores reports; the Node.js CLI performs scans. CryptoScan v1.4.0 and M2PQC analysis run on your machine.</p>
                  <div className="command-block"><code>{scanCommand}</code><button type="button" aria-label="Copy scan command" onClick={() => void copyCommand()}><Clipboard size={17} aria-hidden="true" /></button></div>
                  <div className="cli-steps"><span>01 Install the pinned engine</span><span>02 Add service context</span><span>03 Gate CI and compare baselines</span></div>
                  <div className="artifact-downloads">
                    <span>Demo artifacts</span>
                    {source === 'demo' ? (
                      <div>
                        <a href="/demo/cbom.json" download>CBOM <Download size={14} /></a>
                        <a href="/demo/findings.sarif" download>SARIF <Download size={14} /></a>
                        <a href="/demo/remediation.md" download>Remediation <Download size={14} /></a>
                      </div>
                    ) : <p>Load the synthetic demo to access its pre-generated companion artifacts. Your uploaded report remains available as JSON.</p>}
                  </div>
                </div>

                <div className="coverage-panel">
                  <div className="coverage-heading"><KeyRound size={23} strokeWidth={1.5} aria-hidden="true" /><h2>Coverage has boundaries.</h2></div>
                  <p>A static inventory is a starting point, not a compliance certificate.</p>
                  <details>
                    <summary>Review all {report.coverage.limitations.length} limitations <ChevronDown size={17} aria-hidden="true" /></summary>
                    <ul>{report.coverage.limitations.map((limitation) => <li key={limitation}>{limitation}</li>)}</ul>
                  </details>
                  <div className="coverage-stats">
                    <div><strong>{report.coverage.skippedFiles}</strong><span>Skipped files / directories</span></div>
                    <div><strong>{report.scan.linesScanned.toLocaleString()}</strong><span>Lines scanned by engine</span></div>
                  </div>
                </div>
              </section>
            </>
          ) : (
            <div className="findings-empty"><FileJson size={28} aria-hidden="true" /><h3>No report is open.</h3><p>Import a local M2PQC report or retry the synthetic demo.</p><button className="button button-primary" type="button" onClick={() => fileInput.current?.click()}>Import report.json</button></div>
          )}
        </div>
      </main>

      <footer className="toolkit-footer"><div className="toolkit-shell"><span>M2PQC Exposure Toolkit · Local-first discovery and remediation</span><a href="/"><ArrowLeft size={14} aria-hidden="true" /> Back to migration overview</a></div></footer>
    </div>
  )
}
