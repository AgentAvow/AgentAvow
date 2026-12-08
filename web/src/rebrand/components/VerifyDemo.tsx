import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { getScan } from '../../lib/scanApi'

/**
 * A REAL, live verification — not a mock. Pulls a signed attestation (EdDSA JWS)
 * for a sample tool, fetches our public JWKS, and verifies the signature in your
 * browser with Web Crypto. "Tamper with it" flips a byte so you can watch
 * verification fail — that's the whole point: you can check the math yourself.
 *
 * When the result also carries `jws_pq` (ML-DSA-87, FIPS 204, alongside Ed25519;
 * ADR 0009), that signature is checked too. Browsers have no ML-DSA in Web Crypto,
 * so @noble/post-quantum (pure JS, MIT, pinned) is loaded only when it is needed.
 */

// A real, third-party, high-scoring repo — sigstore/cosign is the signature-
// verification tool itself, so it's thematically apt for a verify-the-signature
// demo (and avoids any self-referential "agenttrust" example).
const DEFAULT = 'sigstore/cosign'

function b64urlToBytes(s: string): Uint8Array {
  s = s.replace(/-/g, '+').replace(/_/g, '/')
  while (s.length % 4) s += '='
  const bin = atob(s)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

type State = { status: 'idle' | 'working' | 'ok' | 'fail' | 'unsupported'; detail?: string }
// The ML-DSA-87 check: absent when the result carries no `jws_pq`.
type PqState = { status: 'absent' | 'ok' | 'fail' | 'error'; detail?: string }
type Jwk = { kid?: string; kty?: string; alg?: string; x?: string; pub?: string }

/** Verify a detached `jws_pq` (`<protected>..<signature>`) over the payload segment of the
 * Ed25519 `jws`, with the AKP key its `kid` names. Loads the ML-DSA code on first use. */
async function verifyPq(jwsPq: string, payloadB64: string, keys: Jwk[]): Promise<PqState> {
  const [h, empty, s] = jwsPq.split('.')
  if (!h || empty !== '' || !s) return { status: 'fail', detail: 'jws_pq is not <protected>..<signature>' }
  let header: { alg?: string; kid?: string }
  try { header = JSON.parse(new TextDecoder().decode(b64urlToBytes(h))) } catch { return { status: 'fail', detail: 'unreadable jws_pq header' } }
  if (header.alg !== 'ML-DSA-87') return { status: 'fail', detail: `unexpected alg ${header.alg ?? '(none)'}` }
  const jwk = keys.find((k) => k.kid === header.kid && k.kty === 'AKP' && k.alg === 'ML-DSA-87' && typeof k.pub === 'string')
  if (!jwk) return { status: 'fail', detail: `no ML-DSA-87 key ${header.kid ?? '(none)'} in the JWKS` }
  try {
    const { ml_dsa87 } = await import('@noble/post-quantum/ml-dsa.js')
    // RFC 9964: ML-DSA with an empty context string (noble's default).
    const ok = ml_dsa87.verify(b64urlToBytes(s), new TextEncoder().encode(`${h}.${payloadB64}`), b64urlToBytes(jwk.pub!))
    return ok ? { status: 'ok', detail: header.kid } : { status: 'fail', detail: 'signature did not verify' }
  } catch (e) {
    return { status: 'error', detail: String((e as Error).message || e) }
  }
}

export function VerifyDemo() {
  const [state, setState] = useState<State>({ status: 'idle' })
  const [pq, setPq] = useState<PqState>({ status: 'absent' })
  const [input, setInput] = useState('')
  const [target, setTarget] = useState(DEFAULT)

  const { data: scan, isFetching } = useQuery({
    queryKey: ['verify-sample', target],
    // getScan: a first scan may answer 202 checking; it polls until the signed result lands.
    queryFn: async () => (await getScan(`/public/scan/${target}`)) as unknown as { jws: string; jws_pq?: string; key_id: string; jwks_url: string },
    retry: 0,
  })

  const loadTarget = () => {
    const m = input.trim().match(/(?:github\.com\/)?([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/)
    if (m) { setTarget(`${m[1]}/${m[2]}`); setState({ status: 'idle' }); setPq({ status: 'absent' }) }
  }

  const run = async (tamper: boolean) => {
    if (!scan?.jws) return
    setState({ status: 'working' })
    setPq({ status: 'absent' })
    try {
      if (!crypto.subtle || !('importKey' in crypto.subtle)) {
        setState({ status: 'unsupported' }); return
      }
      const [h, p, s] = scan.jws.split('.')
      // tamper: flip a character in the payload so the signature no longer matches
      const payload = tamper ? (p[0] === 'A' ? 'B' : 'A') + p.slice(1) : p
      const signingInput = new TextEncoder().encode(`${h}.${payload}`)
      const sig = b64urlToBytes(s)

      const jwks = await fetch('/.well-known/jwks.json').then((r) => r.json())
      const keys: Jwk[] = jwks.keys || []
      // The post-quantum signature covers the same payload segment, so tampering breaks both.
      const pqResult: PqState = scan.jws_pq ? await verifyPq(scan.jws_pq, payload, keys) : { status: 'absent' }
      setPq(pqResult)
      const jwk = keys.find((k) => k.kid === scan.key_id) || keys[0]
      if (!jwk) { setState({ status: 'fail', detail: 'no matching key in JWKS' }); return }

      const key = await crypto.subtle.importKey('jwk', { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, { name: 'Ed25519' }, false, ['verify'])
      const ok = await crypto.subtle.verify({ name: 'Ed25519' }, key, sig as BufferSource, signingInput as BufferSource)
      // Both signatures must pass when both are present (ADR 0009).
      if (ok && pqResult.status === 'fail') setState({ status: 'fail', detail: 'the Ed25519 signature is valid, but the post-quantum one is not' })
      else setState(ok ? { status: 'ok', detail: scan.key_id } : { status: 'fail', detail: tamper ? 'signature no longer matches the tampered payload' : 'signature did not verify' })
    } catch (e) {
      // Older browsers may not support Ed25519 in Web Crypto.
      setState({ status: 'unsupported', detail: String((e as Error).message || e) })
    }
  }

  return (
    <div className="glass rounded-2xl p-6">
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div>
          <div className="font-mono text-[11px] uppercase tracking-wide text-primary-light">Live verification</div>
          <h3 className="mt-1 text-lg font-bold">Verify a real attestation, right here.</h3>
          <p className="text-text-muted text-[13.5px] mt-1 max-w-[54ch]">This runs entirely in your browser against our public keys — no server round-trip for the check. Try any tool:</p>
        </div>
      </div>

      {/* pick a tool to verify */}
      <form onSubmit={(e) => { e.preventDefault(); loadTarget() }} className="mt-3 flex gap-2 items-center rounded-xl border border-border bg-surface p-1.5 pl-3 max-w-[440px]">
        <span className="font-mono text-[12.5px] text-text-muted shrink-0">github.com/</span>
        <input value={input} onChange={(e) => setInput(e.target.value)} placeholder={target}
          className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[13px] text-text placeholder:text-text-muted" />
        <button type="submit" className="text-[12px] font-semibold px-3 py-1.5 rounded-lg text-white bg-primary/80 hover:bg-primary shrink-0">Load</button>
      </form>
      <div className="mt-1.5 font-mono text-[11.5px] text-text-muted">verifying: {target}{isFetching && ' · loading…'}</div>
      {scan?.jws_pq && (
        <p className="mt-1.5 text-[12.5px] text-text-muted max-w-[60ch]">This result is also signed with ML-DSA-87 (FIPS 204), alongside Ed25519. Both signatures are checked; the post-quantum check loads its code only when you press verify.</p>
      )}

      <div className="mt-4 flex gap-2 flex-wrap">
        <button onClick={() => run(false)} disabled={!scan || state.status === 'working'} className="text-[13px] font-semibold px-4 py-2 rounded-xl text-white bg-gradient-to-r from-primary to-primary-dark disabled:opacity-60">
          {state.status === 'working' ? 'Verifying…' : 'Verify the signature'}
        </button>
        <button onClick={() => run(true)} disabled={!scan || state.status === 'working'} className="text-[13px] font-semibold px-4 py-2 rounded-xl border border-border text-text-muted hover:border-danger hover:text-danger transition-colors disabled:opacity-60">
          Tamper with it →
        </button>
      </div>

      {state.status === 'ok' && pq.status === 'error' && (
        // Ed25519 passed but the ML-DSA code did not load: no green tick, since only one
        // of the two signatures was checked.
        <div className="mt-4 rounded-xl p-4 bg-surface border border-border">
          <div className="text-text font-semibold text-[14px]">Ed25519 signature valid · post-quantum signature not checked</div>
          <p className="text-[13px] text-text-muted mt-1">The Ed25519 signature is valid for AgentAvow's key <span className="font-mono">{state.detail}</span>, and the attestation hasn't been altered since it was signed.</p>
          <PqLine pq={pq} />
        </div>
      )}
      {state.status === 'ok' && pq.status !== 'error' && (
        <div className="mt-4 rounded-xl p-4 bg-success/10 border border-success/40">
          <div className="flex items-center gap-2 text-success font-semibold text-[14px]">
            <svg viewBox="0 0 24 24" fill="none" className="w-5 h-5"><circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="1.6" /><path d="M7.5 12.4l3 3 6-6.4" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" /></svg>
            Verified ✓
          </div>
          <p className="text-[13px] text-text-muted mt-1">The signature is valid — this attestation was signed by AgentAvow's key <span className="font-mono">{state.detail}</span> and hasn't been altered.</p>
          <PqLine pq={pq} />
        </div>
      )}
      {state.status === 'fail' && (
        <div className="mt-4 rounded-xl p-4 bg-danger/10 border border-danger/40">
          <div className="flex items-center gap-2 text-danger font-semibold text-[14px]">
            <svg viewBox="0 0 24 24" fill="none" className="w-5 h-5"><circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="1.6" /><path d="M15 9l-6 6M9 9l6 6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" /></svg>
            NOT verified ✗
          </div>
          <p className="text-[13px] text-text-muted mt-1">Verification failed — {state.detail}. This is exactly what you'd see if someone faked or edited the result: the math doesn't lie.</p>
          <PqLine pq={pq} />
        </div>
      )}
      {state.status === 'unsupported' && (
        <p className="mt-4 text-[13px] text-text-muted">Your browser doesn't expose Ed25519 in Web Crypto. You can still verify from the command line or our SDK against the <a href="/.well-known/jwks.json" target="_blank" rel="noopener noreferrer" className="text-primary-light hover:text-primary">public JWKS</a>.</p>
      )}
    </div>
  )
}

/** The second (ML-DSA-87) check, under the Ed25519 result. */
function PqLine({ pq }: { pq: PqState }) {
  if (pq.status === 'absent') return null
  const text = pq.status === 'ok'
    ? <>Post-quantum signature valid too: ML-DSA-87 (FIPS 204), key <span className="font-mono">{pq.detail}</span>, over the same signed bytes.</>
    : pq.status === 'fail'
      ? <>Post-quantum signature (ML-DSA-87) did not verify: {pq.detail}.</>
      : <>The post-quantum signature (ML-DSA-87) could not be checked in this browser ({pq.detail}). Check it from the command line instead.</>
  return <p className="text-[13px] text-text-muted mt-1.5">{text}</p>
}
