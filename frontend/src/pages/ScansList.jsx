import React, { useEffect, useState } from 'react'
import { useNavigate, Link } from 'react-router-dom'
import { listScans, getTargets, createScan } from '../api.js'
import Icon from '../components/Icon.jsx'

const RUNNING = new Set(['queued', 'running'])
export const TARGET_INFO = {
  juiceshop: { name: 'OWASP Juice Shop', desc: 'Online shop · Node.js / TypeScript' },
  vampi: { name: 'VAmPI', desc: 'REST API · Python / Flask' },
  nodegoat: { name: 'OWASP NodeGoat', desc: 'Held-out test app · Node.js / Express' },
}
export const MODE_INFO = {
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

export function Flag({ status }) {
  const label = { confirmed: 'Confirmed', blackbox_only: 'Runtime only', whitebox_only: 'Source only' }[status] || status
  return <span className={'flag flag-' + status}>{status === 'confirmed' && <Icon name="flag" />}{label}</span>
}

function Choice({ name, value, checked, onChange, title, desc }) {
  return (
    <label className={'choice' + (checked ? ' choice-on' : '')}>
      <input type="radio" name={name} value={value} checked={checked} onChange={onChange} />
      <span className="choice-box" aria-hidden />
      <b>{title}</b>
      <span>{desc}</span>
    </label>
  )
}

export default function ScansList() {
  const [scans, setScans] = useState(null)
  const [error, setError] = useState(null)
  const [meta, setMeta] = useState({ targets: [], modes: ['fixed', 'ai'] })
  const [target, setTarget] = useState('')
  const [mode, setMode] = useState('fixed')
  const [busy, setBusy] = useState(false)
  const nav = useNavigate()

  const load = () => listScans().then((s) => { setScans(s); setError(null) }).catch((e) => setError(e.message))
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
          <p className="lead">Request a scan of a practice app, then open its result report.</p>
        </div>
      </header>

      {error && <div className="error" role="alert"><Icon name="alert" /><span>Couldn't reach the API ({error}). Check that the backend container is running.</span></div>}

      <div className="req-layout">
        <section className="sheet">
          <div className="sec">
            <div className="sec-h"><h2>New scan</h2></div>
            <form onSubmit={submit} className="sec-b">
              <fieldset>
                <legend>Target</legend>
                <div className="choice-list">
                  {meta.targets.length === 0 && <p className="empty small">Loading lab targets…</p>}
                  {meta.targets.map((t) => (
                    <Choice key={t} name="target" value={t} checked={target === t} onChange={() => setTarget(t)}
                      title={TARGET_INFO[t]?.name || t} desc={TARGET_INFO[t]?.desc || 'Lab target'} />
                  ))}
                </div>
              </fieldset>
              <fieldset>
                <legend>How to run it</legend>
                <div className="choice-list">
                  {meta.modes.map((m) => (
                    <Choice key={m} name="mode" value={m} checked={mode === m} onChange={() => setMode(m)}
                      title={MODE_INFO[m]?.name || m} desc={MODE_INFO[m]?.desc || ''} />
                  ))}
                </div>
              </fieldset>
              <div className="new-scan-go">
                <button className="btn btn-lg" disabled={busy || !target} type="submit">{busy ? 'Starting…' : 'Start scan'}</button>
                <span className="muted small">A full scan takes about 10–20 minutes.</span>
              </div>
            </form>
          </div>
        </section>

        <section className="sheet">
          <div className="sec">
            <div className="sec-h">
              <h2>History</h2>
              {scans && scans.length > 0 && (
                <span className="hist-sum">
                  <span><b>{scans.length}</b> scans</span><span><b>{running}</b> running</span>
                  <span><b>{confirmed}</b> confirmed vulnerabilities in total</span>
                </span>
              )}
            </div>
            {scans === null ? <p className="empty">Loading…</p>
              : scans.length === 0 ? <p className="empty"><b>No scans yet.</b>Pick a target and start one; its report appears here.</p>
              : (
                <div className="table-wrap">
                  <table>
                    <thead><tr>
                      <th>Target</th><th className="hide-sm">Started</th><th className="hide-sm">Took</th>
                      <th>Status</th><th className="num">Findings</th><th>Result</th>
                    </tr></thead>
                    <tbody>
                      {scans.map((s) => (
                        <tr key={s.scan_id} className="clickable" onClick={() => nav(`/scans/${s.scan_id}`)}>
                          <td className="hist-target">
                            <Link to={`/scans/${s.scan_id}`} onClick={(e) => e.stopPropagation()}>{TARGET_INFO[s.target]?.name || s.target}</Link>
                            <span className="muted small">{MODE_INFO[s.mode]?.name || s.mode}</span>
                          </td>
                          <td className="hide-sm muted">{ago(s.started_at || s.created_at)}</td>
                          <td className="hide-sm muted">{took(s.started_at, s.finished_at) || '—'}</td>
                          <td><StatusPill status={s.status} /></td>
                          <td className="num">{s.findings}</td>
                          <td>{s.confirmed > 0
                            ? <span className="flag flag-confirmed"><Icon name="flag" />{s.confirmed} confirmed</span>
                            : <span className="muted small">{RUNNING.has(s.status) ? 'pending' : 'none confirmed'}</span>}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
          </div>
        </section>
      </div>
    </div>
  )
}
