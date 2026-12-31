import { ArrowRight, ShieldCheck } from 'lucide-react'

export function QuantumVisual() {
  return (
    <div className="quantum-visual" aria-hidden="true">
      <div className="visual-status">
        <span className="status-dot" />
        <span>HYBRID MIGRATION ENGINE</span>
        <span className="status-active">ACTIVE</span>
      </div>

      <svg className="quantum-orbit" viewBox="0 0 600 600" fill="none">
        <circle cx="300" cy="300" r="220" stroke="currentColor" strokeOpacity="0.2" />
        <circle cx="300" cy="300" r="164" stroke="currentColor" strokeOpacity="0.28" strokeDasharray="3 10" />
        <circle cx="300" cy="300" r="106" stroke="currentColor" strokeOpacity="0.35" />
        <path d="M80 300H520M300 80V520" stroke="currentColor" strokeOpacity="0.08" />
        <path d="M144 156L456 444M456 156L144 444" stroke="currentColor" strokeOpacity="0.06" />

        <g className="orbit orbit-forward">
          <circle cx="300" cy="80" r="7" fill="var(--visual-accent)" />
          <circle cx="300" cy="80" r="16" stroke="var(--visual-accent)" strokeOpacity="0.25" />
        </g>
        <g className="orbit orbit-reverse">
          <circle cx="464" cy="300" r="5" fill="var(--visual-text)" />
          <circle cx="136" cy="300" r="5" fill="var(--visual-text)" />
        </g>

        <g className="visual-node">
          <rect x="61" y="275" width="100" height="50" rx="25" fill="var(--visual-surface)" stroke="currentColor" strokeOpacity="0.35" />
          <text x="111" y="306" textAnchor="middle" fill="currentColor">CLASSICAL</text>
        </g>
        <g className="visual-node">
          <rect x="439" y="275" width="100" height="50" rx="25" fill="var(--visual-surface)" stroke="var(--visual-accent)" strokeOpacity="0.8" />
          <text x="489" y="306" textAnchor="middle" fill="var(--visual-accent)">PQC</text>
        </g>
      </svg>

      <div className="visual-core">
        <ShieldCheck size={38} strokeWidth={1.4} />
        <strong>PQC</strong>
        <span>CORE READY</span>
      </div>

      <div className="visual-caption">
        <span>CLASSICAL</span>
        <ArrowRight size={16} />
        <span>RUN SIDE BY SIDE</span>
        <ArrowRight size={16} />
        <span className="caption-accent">PQC</span>
      </div>
    </div>
  )
}
