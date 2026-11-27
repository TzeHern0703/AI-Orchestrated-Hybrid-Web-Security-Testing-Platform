import React, { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { listScans, getTargets, createScan } from '../api.js'

const RUNNING = new Set(['queued', 'running'])
const TARGET_INFO = {
  juiceshop: { name: 'OWASP Juice Shop', desc: 'Online shop · Node.js / TypeScript' },
  vampi: { name: 'VAmPI', desc: 'REST API · Python / Flask' },
  nodegoat: { name: 'OWASP NodeGoat', desc: 'Held-out test app · Node.js / Express' },
}
const MODE_INFO = {
  fixed: { name: 'Fixed pipeline', desc: 'Runs every tool in a set order' },
  ai: { name: 'AI commander', desc: 'A local AI picks the next tool' },
}

export function ago(iso) {
  if (!iso) return '—'
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000)
  if (s < 60) return 'just now'
  if (s < 3600) return `${Math.floor(s / 60)} min ago`
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`
  return new Date(iso).toLocaleDateString()
}
export function took(a, b) {
  if (!a || !b) return null
  const s = Math.round((new Date(b) - new Date(a)) / 1000)
  return s >= 60 ? `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, '0')}s` : `${s}s`
}

export function StatusPill({ status }) {
  return <span className={'pill pill-' + status}>{RUNNING.has(status) && <span className="pulse" />}{status}</span>
}

export default function ScansList() {
  const [scans, setScans] = useState(null)
  const [error, setError] = useState(null)
  const [meta, setMeta] = useState({ targets: [], modes: ['fixed', 'ai'] })
  const [target, setTarget] = useState('')
  const [mode, setMode] = useState('fixed')
  const [busy, setBusy] = useState(false)
  const nav = useNavigate()

  const load = () => listScans().then(setScans).catch((e) => setError(e.message))
  useEffect(() => {
    getTargets().then((m) => { setMeta(m); setTarget(m.targets[0] || '') }).catch(() => {})
    load()
    const t = setInterval(load, 5000) // keep the list fresh while scans run
    return () => clearInterval(t)
  }, [])

  async function submit(e) {
    e.preventDefault()
    setBusy(true); setError(null)
    try {
      const { scan_id } = await createScan(target, mode)
      nav(`/scans/${scan_id}`)
    } catch (e) { setError(e.message); setBusy(false) }
  }

  const running = (scans || []).filter((s) => RUNNING.has(s.status)).length
  const confirmed = (scans || []).reduce((n, s) => n + s.confirmed, 0)

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <h1>Scans</h1>
          <p className="lead">Start a scan against a practice app, then open it to see what happened.</p>
        </div>
      </header>

      <section className="card">
        <h2>New scan</h2>
        <form onSubmit={submit} className="new-scan">
          <fieldset>
            <legend>1. Pick a target</legend>
            <div className="choice-grid">
              {meta.targets.map((t) => (
                <label key={t} className={'choice' + (target === t ? ' choice-on' : '')}>
                  <input type="radio" name="target" value={t} checked={target === t} onChange={() => setTarget(t)} />
                  <b>{TARGET_INFO[t]?.name || t}</b>
                  <span>{TARGET_INFO[t]?.desc || 'Lab target'}</span>
                </label>
              ))}
            </div>
          </fieldset>
          <fieldset>
            <legend>2. Pick how to run it</legend>
            <div className="choice-grid">
              {meta.modes.map((m) => (
                <label key={m} className={'choice' + (mode === m ? ' choice-on' : '')}>
                  <input type="radio" name="mode" value={m} checked={mode === m} onChange={() => setMode(m)} />
                  <b>{MODE_INFO[m]?.name || m}</b>
                  <span>{MODE_INFO[m]?.desc || ''}</span>
                </label>
              ))}
            </div>
          </fieldset>
          <div className="new-scan-go">
            <button className="btn btn-lg" disabled={busy || !target} type="submit">{busy ? 'Starting…' : 'Start scan'}</button>
            <span className="muted small">A full scan takes about 10–20 minutes.</span>
          </div>
        </form>
      </section>

      {error && <div className="error">Error: {error}</div>}

      <section className="card">
        <div className="card-head">
          <h2>History</h2>
          {scans && scans.length > 0 && (
            <span className="muted small">{scans.length} scans · {running} running · {confirmed} confirmed vulnerabilities in total</span>
          )}
        </div>
        {scans === null ? <p className="muted">Loading…</p>
          : scans.length === 0 ? <p className="muted">No scans yet. Start one above.</p>
          : (
            <div className="scan-list">
              {scans.map((s) => (
                <button key={s.scan_id} className="scan-row" onClick={() => nav(`/scans/${s.scan_id}`)}>
                  <span className="scan-target">
                    <b>{TARGET_INFO[s.target]?.name || s.target}</b>
                    <span className="muted small">{MODE_INFO[s.mode]?.name || s.mode} · {ago(s.started_at || s.created_at)}
                      {took(s.started_at, s.finished_at) ? ' · took ' + took(s.started_at, s.finished_at) : ''}</span>
                  </span>
                  <StatusPill status={s.status} />
                  <span className="scan-num"><b>{s.findings}</b><span>findings</span></span>
                  <span className={'scan-num' + (s.confirmed ? ' scan-num-hi' : '')}><b>{s.confirmed}</b><span>confirmed</span></span>
                  <span className="scan-go" aria-hidden>›</span>
                </button>
              ))}
            </div>
          )}
      </section>
    </div>
  )
}
