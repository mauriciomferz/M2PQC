import { useState } from 'react'
import { Check, ChevronDown, Clipboard, KeyRound, ShieldCheck, Terminal } from 'lucide-react'

const commands = `cd control-plane
export PATH="$(cd .. && pwd)/.runtime/node-v26.15.1-darwin-arm64/bin:$PATH"
PYTHONPATH=src .venv/bin/python -m m2pqc --root . --port 8080

# In another terminal, from control-plane:
umask 077
curl -sS http://127.0.0.1:8080/v1/pqc-tokens -H 'Authorization: Bearer token-dev-ci' -H 'Content-Type: application/json' -d '{"lifetimeSeconds":300}' > issued.json
.venv/bin/python -c 'import json; print(json.dumps({"token": json.load(open("issued.json"))["token"]}))' > verify-request.json
curl -sS http://127.0.0.1:8080/v1/pqc-tokens/verify -H 'Authorization: Bearer token-dev-ci' -H 'Content-Type: application/json' --data @verify-request.json
# Repeat verify to see TOKEN_REPLAYED, or use /v1/pqc-tokens/introspect for non-consuming reconciliation.`

export function TokenVaultEvidence() {
  const [state, setState] = useState('')
  const [failed, setFailed] = useState(false)

  const copyCommands = async () => {
    try {
      await navigator.clipboard.writeText(commands)
      setState('HTTP token flow copied.')
      setFailed(false)
    } catch {
      setState('Clipboard access is unavailable. Select the commands and copy them manually.')
      setFailed(true)
    }
  }

  return (
    <section className="token-vault-evidence" id="token-vault" aria-labelledby="token-vault-title">
      <div className="token-vault-heading">
        <div>
          <p className="section-label">WORKING LOCAL HTTP SERVICE</p>
          <h2 id="token-vault-title">Hybrid tokens. <em>One verified use.</em></h2>
        </div>
        <span className="token-vault-status"><ShieldCheck size={15} aria-hidden="true" /> HTTP + SOFTHSM TESTED</span>
      </div>
      <p className="token-vault-intro">An authenticated token API now issues Ed25519 AND ML-DSA-65 tokens, consumes them atomically during verification, and persists replay and revocation state across restarts. Bearer tokens stay out of storage.</p>

      <div className="token-vault-metrics" aria-label="Token HTTP lifecycle security properties">
        <div><strong>4</strong><span>Authenticated routes</span><small>Issue · verify · introspect · revoke</small></div>
        <div><strong>1</strong><span>Successful consumer</span><small>Concurrent replays fail closed</small></div>
        <div><strong>0</strong><span>Bearer tokens stored</span><small>Only SHA-256 digests and metadata</small></div>
      </div>

      <div className="token-vault-body">
        <div className="token-vault-details">
          <KeyRound size={25} strokeWidth={1.5} aria-hidden="true" />
          <h3>Verify once. Revoke before use.</h3>
          <p><code>m2pqc1</code> binds canonical protected headers and claims to both signatures. The server derives subject, tenant, issuer and audience from authenticated configuration—not caller-selected claims.</p>
          <ul>
            <li><Check size={15} aria-hidden="true" /> Atomic active-to-consumed verification</li>
            <li><Check size={15} aria-hidden="true" /> Tenant-scoped, version-checked revocation</li>
            <li><Check size={15} aria-hidden="true" /> Non-consuming introspection for recovery</li>
          </ul>
          <details>
            <summary>Read the custody and verification limits <ChevronDown size={17} aria-hidden="true" /></summary>
            <ul>
              <li>SoftHSM is software, and the ML-DSA seed is unwrapped in memory for signing; this is not hardware-sealed PQC custody or production approval.</li>
              <li>Automatic token-key rotation is not implemented. Development identities are static; production uses configured OIDC/mTLS principal bindings.</li>
              <li>Public-key-only CLI verification remains reusable and does not prevent replay. Only authenticated HTTP verification consumes the token.</li>
              <li>Applications must integrate <code>m2pqc1</code>; existing JWTs are not transparently upgraded.</li>
            </ul>
          </details>
        </div>

        <div className="token-vault-cli">
          <Terminal size={24} strokeWidth={1.5} aria-hidden="true" />
          <span>RUN AFTER THE LOCAL SETUP</span>
          <h3>Issue. Consume. Reconcile.</h3>
          <p>The first request initializes the local vault. Verification persists consumption before responding; introspection reconciles an uncertain result.</p>
          <pre><code>{commands}</code></pre>
          <button type="button" onClick={() => void copyCommands()}><Clipboard size={16} aria-hidden="true" /> Copy HTTP token flow</button>
          {state && <p className={failed ? 'token-vault-copy-error' : 'token-vault-copy-state'} role={failed ? 'alert' : 'status'}>{state}</p>}
        </div>
      </div>
    </section>
  )
}
