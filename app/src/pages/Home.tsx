import {
  ArrowDown,
  ArrowRight,
  ArrowUpRight,
  Check,
  KeyRound,
  Layers3,
  LockKeyhole,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react'
import { QuantumVisual } from '../components/QuantumVisual'
import { DeploymentExplorer } from '../sections/DeploymentExplorer'
import { Header } from '../sections/Header'
import { ReadinessCheck } from '../sections/ReadinessCheck'

export default function Home() {
  return (
    <>
      <a className="skip-link" href="#main-content">Skip to main content</a>
      <Header />

      <main id="main-content">
        <section className="hero" id="top">
          <div className="container hero-grid">
            <div className="hero-copy">
              <div className="hero-kicker">
                <span className="status-dot" />
                POST-QUANTUM CRYPTOGRAPHY, MADE PRACTICAL
              </div>
              <h1>
                You can’t stop quantum computers from arriving.
                <em>You can stop them from reading your data.</em>
              </h1>
              <p className="hero-intro">
                Migrate your applications and systems to post-quantum cryptography before it’s too late—without ripping out what already works.
              </p>
              <div className="hero-actions">
                <a className="button button-primary" href="#readiness">
                  Plan your migration
                  <ArrowRight size={18} aria-hidden="true" />
                </a>
                <a className="text-link" href="#approach">
                  Explore the approach
                  <ArrowDown size={17} aria-hidden="true" />
                </a>
              </div>
              <div className="hero-assurances" aria-label="Migration principles">
                <span><Check size={15} aria-hidden="true" />No rip-and-replace</span>
                <span><Check size={15} aria-hidden="true" />Public-key-only verification</span>
                <span><Check size={15} aria-hidden="true" />No rushed cutover</span>
              </div>
            </div>
            <QuantumVisual />
          </div>
        </section>

        <section className="qday-section" id="approach">
          <div className="container qday-grid">
            <div className="qday-copy">
              <p className="section-label section-label-dark">ZERO-DAY QUANTUM PROTECTION</p>
              <h2>Protected when Q-day arrives. Not scrambling after it.</h2>
              <p>
                Be protected the day cryptographically relevant quantum computers arrive, with a migration path you can start today and complete at your own pace.
              </p>
            </div>
            <ol className="qday-timeline">
              <li>
                <span className="qday-stage">TODAY</span>
                <div>
                  <strong>Start hybrid.</strong>
                  <p>Classical and post-quantum cryptography operate side by side while your systems keep running.</p>
                </div>
                <Layers3 size={24} strokeWidth={1.4} aria-hidden="true" />
              </li>
              <li>
                <span className="qday-stage">Q-DAY</span>
                <div>
                  <strong>Stay protected.</strong>
                  <p>Your PQC migration is already in place—not an emergency project waiting to begin.</p>
                </div>
                <ShieldCheck size={24} strokeWidth={1.4} aria-hidden="true" />
              </li>
              <li>
                <span className="qday-stage">BEYOND</span>
                <div>
                  <strong>Keep adapting.</strong>
                  <p>Adopt stronger algorithms as standards and threats evolve, without redesigning your applications.</p>
                </div>
                <RefreshCw size={24} strokeWidth={1.4} aria-hidden="true" />
              </li>
            </ol>
          </div>
        </section>

        <section className="features-section">
          <div className="container">
            <div className="section-heading">
              <h2>One migration. Built to keep working.</h2>
              <p>Move cryptographic complexity into a dedicated control plane, while your applications continue using the systems they already know.</p>
            </div>

            <div className="feature-layout">
              <article className="feature feature-primary">
                <div className="feature-icon"><KeyRound size={25} strokeWidth={1.5} aria-hidden="true" /></div>
                <h3>Hybrid PQC tokens <span className="feature-status">LOCAL HTTP SERVICE</span></h3>
                <p>
                  Issue <code>m2pqc1</code> tokens with Ed25519 <strong>and</strong> ML-DSA-65 (FIPS 204). Authenticated verification consumes each token once; persistent state stops replay after concurrency and restarts.
                </p>
                <div className="token-diagram" aria-label="Ed25519 and ML-DSA-65 signatures both connect to the hybrid verifier">
                  <div className="token-lanes">
                    <span className="token-pill">ED25519 SIGNATURE</span>
                    <span className="token-pill token-pill-accent">ML-DSA-65 SIGNATURE</span>
                  </div>
                  <ArrowRight size={23} strokeWidth={1.4} aria-hidden="true" />
                  <div className="token-destination">
                    <Layers3 size={24} strokeWidth={1.4} aria-hidden="true" />
                    <strong>HYBRID VERIFIER</strong>
                    <span>BOTH MUST PASS</span>
                  </div>
                </div>
                <span className="feature-footnote">Both signatures must pass. Revocation and introspection are tenant-scoped; public-key-only verification remains reusable and is not replay safe.</span>
                <a className="feature-link" href="/toolkit#token-vault">Inspect token service and vault <ArrowUpRight size={15} aria-hidden="true" /></a>
              </article>

              <div className="feature-stack">
                <article className="feature">
                  <div className="feature-icon"><LockKeyhole size={24} strokeWidth={1.5} aria-hidden="true" /></div>
                  <h3>Vault-protected development keys</h3>
                  <p>Ed25519 and AES-256 wrapping keys are non-exportable SoftHSM objects. The ML-DSA seed is AES-GCM-wrapped at rest, then software-unwrapped inside each local signing operation.</p>
                  <div className="key-boundary" aria-hidden="true">
                    <span>SOFTHSM BOUNDARY</span>
                    <div><LockKeyhole size={20} />NON-EXPORTABLE OBJECTS</div>
                  </div>
                  <span className="feature-footnote">Not hardware-sealed PQC signing. Automatic rotation is not implemented.</span>
                </article>

                <article className="feature" id="agility">
                  <div className="feature-icon"><RefreshCw size={24} strokeWidth={1.5} aria-hidden="true" /></div>
                  <h3>Crypto agility</h3>
                  <p>Select explicit FIPS 203/204/205 profiles, generate migration plans, and test provider behavior. Protocol and relying-party changes still require qualification.</p>
                  <div className="algorithm-flow" aria-hidden="true">
                    <span>CURRENT</span><ArrowRight size={17} /><span>NEXT</span><ArrowRight size={17} /><span>WHAT’S NEXT</span>
                  </div>
                  <div className="agility-proof">
                    <span>FIPS 203 · FIPS 204 · FIPS 205</span>
                    <strong>153 selected NIST known-answer cases passed.</strong>
                    <a href="/toolkit#qualification">Inspect qualification evidence <ArrowUpRight size={15} aria-hidden="true" /></a>
                  </div>
                </article>
              </div>
            </div>
          </div>
        </section>

        <section className="deployment-section" id="deployment">
          <div className="container">
            <div className="section-heading deployment-heading">
              <div>
                <p className="section-label">DEPLOY YOUR WAY</p>
                <h2>Your architecture. Your boundary.</h2>
              </div>
              <p>Run as a SaaS service, in your private cloud, or on-premises. Data sovereignty is built in: your keys and data stay where you choose.</p>
            </div>
            <DeploymentExplorer />
          </div>
        </section>

        <section className="readiness-section" id="readiness">
          <div className="container readiness-grid">
            <div className="readiness-copy">
              <p className="section-label">A PRACTICAL FIRST STEP</p>
              <h2>Where should your migration begin?</h2>
              <p>Answer three questions to get a starting plan shaped around your environment, key handling, and timing.</p>
              <div className="readiness-note">
                <ShieldCheck size={22} strokeWidth={1.5} aria-hidden="true" />
                <span>No sign-up. No data collection. Just a useful place to start.</span>
              </div>
            </div>
            <ReadinessCheck />
          </div>
        </section>

        <section className="closing-section">
          <div className="container closing-grid">
            <h2>Quantum computing won’t wait. Neither should your migration.</h2>
            <a className="button button-primary" href="#readiness">
              Start your readiness check
              <ArrowUpRight size={18} aria-hidden="true" />
            </a>
          </div>
        </section>
      </main>

      <footer className="site-footer">
        <div className="container footer-inner">
          <div>
            <a className="brand brand-footer" href="#top" aria-label="M2PQC home">
              <span className="brand-mark" aria-hidden="true"><span /></span>
              <span>M2PQC</span>
            </a>
            <p>Post-quantum migration, without the disruption.</p>
          </div>
          <nav className="footer-nav" aria-label="Footer navigation">
            <a href="#approach">Approach</a>
            <a href="#deployment">Deployment</a>
            <a href="#agility">Crypto agility</a>
            <a href="/toolkit#qualification">Qualification evidence</a>
            <a href="/toolkit">Toolkit</a>
            <a href="#readiness">Readiness</a>
          </nav>
        </div>
      </footer>
    </>
  )
}
