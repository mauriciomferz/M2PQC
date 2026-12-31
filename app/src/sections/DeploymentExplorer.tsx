import { useState } from 'react'
import { Check, Cloud, Network, Server, ShieldCheck, type LucideIcon } from 'lucide-react'

type Deployment = {
  id: string
  name: string
  icon: LucideIcon
  summary: string
  boundary: string
  detail: string
  points: string[]
}

const deployments: Deployment[] = [
  {
    id: 'saas',
    name: 'SaaS',
    icon: Cloud,
    summary: 'A managed path to PQC, without adding operational overhead.',
    boundary: 'M2PQC MANAGED ENVIRONMENT',
    detail: 'Your applications connect to a managed control plane while key operations remain inside the KMS boundary.',
    points: ['Managed service operations', 'Scheduled key rotation', 'Side-by-side classical and PQC tokens'],
  },
  {
    id: 'private-cloud',
    name: 'Private cloud',
    icon: Network,
    summary: 'Keep the migration plane inside your cloud boundary.',
    boundary: 'YOUR PRIVATE CLOUD',
    detail: 'Deploy within your virtual private cloud and align key custody, networking, and operations with your existing controls.',
    points: ['Your network boundary', 'Your cloud policies', 'Your operational controls'],
  },
  {
    id: 'on-prem',
    name: 'On-premises',
    icon: Server,
    summary: 'Retain direct control over your systems, keys, and data.',
    boundary: 'YOUR INFRASTRUCTURE',
    detail: 'Run the migration architecture in your own environment to support strict residency and sovereignty requirements.',
    points: ['Your physical environment', 'Your residency requirements', 'Your key and data custody'],
  },
]

export function DeploymentExplorer() {
  const [selectedId, setSelectedId] = useState('private-cloud')
  const selected = deployments.find((deployment) => deployment.id === selectedId) ?? deployments[0]
  const SelectedIcon = selected.icon

  return (
    <div className="deployment-explorer">
      <div className="deployment-options" aria-label="Choose a deployment model">
        {deployments.map((deployment) => {
          const Icon = deployment.icon
          const isSelected = deployment.id === selected.id

          return (
            <button
              key={deployment.id}
              className={`deployment-option${isSelected ? ' is-selected' : ''}`}
              type="button"
              aria-pressed={isSelected}
              onClick={() => setSelectedId(deployment.id)}
            >
              <Icon size={22} strokeWidth={1.6} aria-hidden="true" />
              <span>
                <strong>{deployment.name}</strong>
                <small>{deployment.summary}</small>
              </span>
              <span className="deployment-radio" aria-hidden="true">
                {isSelected && <Check size={14} strokeWidth={2.5} />}
              </span>
            </button>
          )
        })}
      </div>

      <div className="architecture-panel" aria-live="polite">
        <div className="architecture-topline">
          <span>REFERENCE ARCHITECTURE</span>
          <span className="architecture-state"><span className="status-dot" /> SELECTED</span>
        </div>
        <div className="architecture-diagram" aria-hidden="true">
          <div className="architecture-boundary">
            <span>{selected.boundary}</span>
            <div className="architecture-core">
              <SelectedIcon size={30} strokeWidth={1.4} />
              <strong>{selected.name}</strong>
              <small>M2PQC CONTROL PLANE</small>
            </div>
            <div className="architecture-nodes">
              <span>YOUR APPS</span>
              <span>KMS</span>
              <span>DATA</span>
            </div>
          </div>
        </div>
        <div className="architecture-copy">
          <p>{selected.detail}</p>
          <ul>
            {selected.points.map((point) => (
              <li key={point}><ShieldCheck size={17} aria-hidden="true" />{point}</li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  )
}
