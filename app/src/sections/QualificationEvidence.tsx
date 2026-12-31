import { useState } from 'react'
import {
  Check,
  ChevronDown,
  Clipboard,
  Download,
  ExternalLink,
  FileCheck2,
  ShieldCheck,
} from 'lucide-react'

const qualificationCommand = 'cd toolkit && npm run qualify'
const vectorHash = '423b0aac947d32288013577715754c8cc68c36eda69455c02436c31afb96f368'
const evidenceFiles = [
  { name: 'NIST known-answer results', file: 'nist-kat.json' },
  { name: 'Interoperability results', file: 'interoperability.json' },
  { name: 'Combined summary', file: 'qualification-summary.json' },
]

export function QualificationEvidence() {
  const [copyState, setCopyState] = useState('')

  const copyCommand = async () => {
    try {
      await navigator.clipboard.writeText(qualificationCommand)
      setCopyState('Qualification command copied.')
    } catch {
      setCopyState('Clipboard access is unavailable. Select the command and copy it manually.')
    }
  }

  return (
    <section className="qualification-evidence" id="qualification" aria-labelledby="qualification-title">
      <div className="qualification-heading">
        <div>
          <p className="section-label">TOOLKIT 0.3.0 / LATEST LOCAL EVIDENCE</p>
          <h2 id="qualification-title">Prove the primitive. <em>Then qualify the protocol.</em></h2>
        </div>
        <span className="qualification-status"><Check size={17} aria-hidden="true" /> PASS</span>
      </div>

      <p className="qualification-intro">
        The actual Node.js/OpenSSL provider passed selected official NIST known-answer cases and two-way primitive interoperability against an independent implementation. These are reproducible test results—not a production certification.
      </p>
      <p className="qualification-runtime"><Check size={15} aria-hidden="true" /> Qualified runtime: Node.js 26.15.1 LTS · OpenSSL 3.5.10</p>

      <div className="qualification-metrics" aria-label="Qualification results">
        <div><strong>153</strong><span>NIST cases passed</span><small>18 keyGen · 105 decapsulation · 30 sigVer</small></div>
        <div><strong>8</strong><span>Interop profiles</span><small>All ML-KEM and ML-DSA, plus two SLH-DSA profiles</small></div>
        <div><strong>16</strong><span>Two-way operations</span><small>OpenSSL → Noble and Noble → OpenSSL</small></div>
        <div><strong>38</strong><span>Regression tests passed</span><small>Zero production dependency vulnerabilities reported</small></div>
      </div>

      <div className="qualification-body">
        <div className="qualification-scope">
          <FileCheck2 size={25} strokeWidth={1.5} aria-hidden="true" />
          <h3>Reproducible, bounded evidence.</h3>
          <p>
            NIST ACVP-Server <code>v1.1.0.42</code> is pinned to commit <code>15c0f3d</code>. The run preserves source sample status and verifies the bundle before execution.
          </p>
          <details>
            <summary>Review exact scope and limitations <ChevronDown size={17} aria-hidden="true" /></summary>
            <ul>
              <li>ML-KEM and ML-DSA key-generation and ML-DSA verification sources are marked <code>isSample=false</code>.</li>
              <li>ML-KEM encapsulation/decapsulation and SLH-DSA sources are marked <code>isSample=true</code>.</li>
              <li>ML-KEM vectors are exercised through decapsulation; deterministic encapsulation is not claimed.</li>
              <li>Noble 0.8.1 is a development-only oracle and states that it has not been independently audited.</li>
              <li>This is not exhaustive ACVP/ACVTS validation, protocol qualification, HSM custody, CMVP validation, or production approval.</li>
            </ul>
          </details>
          <a className="qualification-source-link" href="https://github.com/usnistgov/ACVP-Server/tree/15c0f3deeefbfa8cb6cd32a99e1ca3b738c66bf0" target="_blank" rel="noreferrer">
            Inspect pinned NIST source <ExternalLink size={14} aria-hidden="true" />
          </a>
        </div>

        <div className="qualification-gate">
          <ShieldCheck size={25} strokeWidth={1.5} aria-hidden="true" />
          <span>BLOCKING CI RELEASE GATE</span>
          <h3>One command. No silent fallback.</h3>
          <p>The workflow fails on vector drift, qualification failure, regression failure, or a production dependency audit finding.</p>
          <div className="command-block">
            <code>{qualificationCommand}</code>
            <button type="button" aria-label="Copy qualification command" onClick={() => void copyCommand()}>
              <Clipboard size={17} aria-hidden="true" />
            </button>
          </div>
          {copyState && <p className="qualification-copy-state" role="status">{copyState}</p>}
          <small>Required check: <code>qualification</code></small>
        </div>
      </div>

      <div className="qualification-downloads">
        <span>Download the tested JSON evidence</span>
        <div>
          {evidenceFiles.map((artifact) => (
            <a key={artifact.file} href={`/qualification/${artifact.file}`} download>
              {artifact.name} <Download size={14} aria-hidden="true" />
            </a>
          ))}
        </div>
      </div>

      <p className="qualification-hash">Bundle SHA-256 <code>{vectorHash}</code></p>
    </section>
  )
}
