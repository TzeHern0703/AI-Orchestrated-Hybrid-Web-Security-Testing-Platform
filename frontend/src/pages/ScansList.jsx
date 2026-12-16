import React, { useEffect, useState } from 'react'
import { useNavigate, Link } from 'react-router-dom'
import { listScans } from '../api.js'
import Icon from '../components/Icon.jsx'
import { MODES, targetInfo } from '../targets.js'

const RUNNING = new Set(['queued', 'running'])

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

const STATUS_WORD = { queued: 'Waiting', running: 'Checking', done: 'Finished', failed: 'Failed' }
export function StatusPill({ status }) {
  return <span className={'pill pill-' + status}>{RUNNING.has(status) && <span className="pulse" />}{STATUS_WORD[status] || status}</span>
}

// How sure we are about one result, in words (the engine's status).
export const FLAG_LABEL = { confirmed: 'Both checks agree', blackbox_only: 'Seen while attacking', whitebox_only: 'In the code only' }
export function Flag({ status }) {
  return <span className={'flag flag-' + status}>{status === 'confirmed' && <Icon name="link" />}{FLAG_LABEL[status] || status}</span>
}

// Every check ever run, newest first.
export default function ScansList() {
  const [scans, setScans] = useState(null)
  const [error, setError] = useState(null)
  const nav = useNavigate()

  useEffect(() => {
    const load = () => listScans().then((s) => { setScans(s); setError(null) }).catch((e) => setError(e.message))
    load()
    const t = setInterval(load, 5000) // keep the list fresh while checks run
    return () => clearInterval(t)
  }, [])

  const running = (scans || []).filter((s) => RUNNING.has(s.status)).length
  const confirmed = (scans || []).reduce((n, s) => n + s.confirmed, 0)

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <h1>All checks</h1>
          <p className="lead">Every check run in the lab, newest first. Open one to see its warning and what to fix.</p>
        </div>
        <Link className="btn" to="/"><Icon name="play" />Start a new check</Link>
      </header>

      {error && <div className="error" role="alert"><Icon name="alert" /><span>Couldn't reach the platform ({error}). Check that the backend is running.</span></div>}

      <section className="panel">
        <div className="panel-h">
          <h2>History</h2>
          {scans && scans.length > 0 && (
            <span className="hist-sum">
              <span><b>{scans.length}</b> checks</span><span><b>{running}</b> running</span>
              <span><b>{confirmed}</b> problems confirmed by both checks, in total</span>
            </span>
          )}
        </div>
        {scans === null ? <p className="empty">Loading…</p>
          : scans.length === 0 ? <p className="empty"><b>No checks yet.</b>Pick an app on the Apps page and press “Check this app”.</p>
          : (
            <div className="table-wrap">
              <table>
                <thead><tr>
                  <th>App</th><th className="hide-sm">Started</th><th className="hide-sm">Took</th>
                  <th>Status</th><th className="num hide-sm">Findings</th><th>Result</th>
                </tr></thead>
                <tbody>
                  {scans.map((s) => (
                    <tr key={s.scan_id} className="clickable" onClick={() => nav(`/scans/${s.scan_id}`)}>
                      <td className="hist-target">
                        <Link to={`/scans/${s.scan_id}`} onClick={(e) => e.stopPropagation()}>{targetInfo(s.target).short}</Link>
                        <span className="muted small">{MODES[s.mode]?.name || s.mode}</span>
                      </td>
                      <td className="hide-sm muted">{ago(s.started_at || s.created_at)}</td>
                      <td className="hide-sm muted">{took(s.started_at, s.finished_at) || '—'}</td>
                      <td><StatusPill status={s.status} /></td>
                      <td className="num hide-sm">{s.findings}</td>
                      <td>{s.confirmed > 0
                        ? <span className="flag flag-confirmed"><Icon name="link" />{s.confirmed} confirmed</span>
                        : <span className="muted small">{RUNNING.has(s.status) ? 'pending' : s.status === 'failed' ? 'did not finish' : 'none confirmed'}</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
      </section>
    </div>
  )
}
