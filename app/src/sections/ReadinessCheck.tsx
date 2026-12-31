import { useEffect, useRef, useState, type FormEvent } from 'react'
import { ArrowRight, CheckCircle2, RotateCcw } from 'lucide-react'

type Answers = {
  environment: string
  keys: string
  timing: string
}

const initialAnswers: Answers = { environment: '', keys: '', timing: '' }

const questions = [
  {
    name: 'environment' as const,
    legend: 'Where do your systems run?',
    options: [
      ['saas', 'SaaS'],
      ['private-cloud', 'Private cloud'],
      ['on-prem', 'On-premises'],
    ],
  },
  {
    name: 'keys' as const,
    legend: 'How are private keys handled?',
    options: [
      ['kms', 'In a KMS'],
      ['manual', 'Manually'],
      ['unsure', 'Not sure'],
    ],
  },
  {
    name: 'timing' as const,
    legend: 'When do you want to migrate?',
    options: [
      ['now', 'Starting now'],
      ['year', 'Within 12 months'],
      ['exploring', 'Just exploring'],
    ],
  },
]

function buildPlan(answers: Answers) {
  const environmentStep = {
    saas: 'Map your application and token flows, then define the managed service boundary with your team.',
    'private-cloud': 'Define the trust boundary inside your private cloud and inventory where tokens and private keys are used.',
    'on-prem': 'Inventory your on-premises cryptographic dependencies and document your data-residency requirements.',
  }[answers.environment]

  const keyStep = {
    kms: 'Review your KMS policies and rotation schedules, then identify where hybrid token issuance should begin.',
    manual: 'Move private key operations into a KMS before enabling PQC token issuance.',
    unsure: 'Locate where private keys are stored, who can access them, and how they are rotated today.',
  }[answers.keys]

  const timingStep = {
    now: 'Pilot one low-risk application with classical and PQC tokens running side by side, then expand in phases.',
    year: 'Schedule a hybrid-token pilot this quarter and phase the rollout by application over the coming year.',
    exploring: 'Start a cryptography inventory and prioritize systems protecting data with long-term confidentiality needs.',
  }[answers.timing]

  return [environmentStep, keyStep, timingStep].filter(Boolean) as string[]
}

export function ReadinessCheck() {
  const [answers, setAnswers] = useState<Answers>(initialAnswers)
  const [submitted, setSubmitted] = useState(false)
  const resultRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (submitted) resultRef.current?.focus()
  }, [submitted])

  const updateAnswer = (name: keyof Answers, value: string) => {
    setAnswers((current) => ({ ...current, [name]: value }))
    setSubmitted(false)
  }

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setSubmitted(true)
  }

  const reset = () => {
    setAnswers(initialAnswers)
    setSubmitted(false)
  }

  const plan = submitted ? buildPlan(answers) : []

  return (
    <div className="readiness-shell">
      <form className="readiness-form" onSubmit={handleSubmit} onReset={reset}>
        <div className="readiness-questions">
          {questions.map((question) => (
            <fieldset key={question.name}>
              <legend>{question.legend}</legend>
              <div className="radio-options">
                {question.options.map(([value, label]) => (
                  <label key={value} className="radio-option">
                    <input
                      type="radio"
                      name={question.name}
                      value={value}
                      required
                      checked={answers[question.name] === value}
                      onChange={() => updateAnswer(question.name, value)}
                    />
                    <span>{label}</span>
                  </label>
                ))}
              </div>
            </fieldset>
          ))}
        </div>
        <div className="readiness-actions">
          <button className="button button-primary" type="submit">
            Build my starting plan
            <ArrowRight size={18} aria-hidden="true" />
          </button>
          <button className="button button-quiet" type="reset">
            <RotateCcw size={16} aria-hidden="true" />
            Reset
          </button>
        </div>
        <p className="privacy-note">This check runs entirely in your browser. No information is sent anywhere.</p>
      </form>

      {submitted && (
        <div className="readiness-result" ref={resultRef} tabIndex={-1} aria-live="polite">
          <div className="result-heading">
            <span className="status-dot" />
            <span>YOUR STARTING PLAN</span>
          </div>
          <h3>Start with these three moves.</h3>
          <ul>
            {plan.map((step) => (
              <li key={step}>
                <CheckCircle2 size={21} strokeWidth={1.6} aria-hidden="true" />
                <span>{step}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}
