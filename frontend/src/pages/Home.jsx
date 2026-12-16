import React, { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { listScans, getTargets, getScan, createScan } from '../api.js'
import Icon from '../components/Icon.jsx'
import { WarningBadge, WarningKey } from '../components/Forecast.jsx'
import { forecast } from '../forecast.js'
import { TARGETS, MODES, targetInfo } from '../targets.js'
import { ago, StatusPill } from './ScansList.jsx'

const RUNNING = new Set(['queued', 'running'])

// The front door: one card per practice app, each with its current warning and a way to
// check it. Results come from the existing API (the latest finished scan per app).
export default function Home() {
  const [targets, setTargets] = useState(null)
  const [scans, setScans] = useState(null)
  const [details, setDetails] = useState({}) // scan_id -> full scan (for its warning level)
  const [mode, setMode] = useState('fixed')
  const [busy, setBusy] = useState('')
  const [error, setError] = useState(null)
  const nav = useNavigate()

  useEffect(() => {
    getTargets().then((m) => setTargets(m.targets || [])).catch((e) => { setTargets([]); setError(e.message) })
    const load = () => listScans().then((s) => { setScans(s); setError(null) }).catch((e) => setError(e.message))
    load()
    const t = setInterval(load, 5000)
    return () => clearInterval(t)
  }, [])

  // newest scan per target (any status) and newest FINISHED scan per target
  const latest = useMemo(() => {
    const out = {}
    for (const s of scans || []) {
      const o = (out[s.target] = out[s.target] || {})
      if (!o.any) o.any = s
      if (!o.done && s.status === 'done') o.done = s
    }
    return out
  }, [scans])

  useEffect(() => {
    Object.values(latest).forEach(({ done }) => {
      if (done && !details[done.scan_id]) {
        getScan(done.scan_id).then((d) => setDetails((m) => ({ ...m, [done.scan_id]: d }))).catch(() => {})
      }
    })
  }, [latest]) // eslint-disable-line react-hooks/exhaustive-deps

  async function start(target) {
    setBusy(target); setError(null)
    try {
      const { scan_id } = await createScan(target, mode)
      nav(`/scans/${scan_id}`)
    } catch (e) { setError(e.message); setBusy('') }
  }

  const order = (targets || []).slice().sort((a, b) =>
    (Number(!!TARGETS[a]?.heldOut) - Number(!!TARGETS[b]?.heldOut)) || a.localeCompare(b))

  return (
    <div className="page">
      <header className="page-head home-head">
        <div>
          <h1>Which app should we check?</h1>
          <p className="lead">Each of these is a practice app, built with security holes on purpose, running in a sealed lab
            with no internet access. A check attacks the running app <i>and</i> reads its code, and only raises a red
            warning when both agree.</p>
        </div>
        <fieldset className="modes">
          <legend>How should we check it?</legend>
          <div className="seg" role="radiogroup" aria-label="How to check">
            {Object.entries(MODES).map(([k, m]) => (
              <label key={k} className={'seg-opt' + (mode === k ? ' seg-on' : '')}>
                <input type="radio" name="mode" value={k} checked={mode === k} onChange={() => setMode(k)} />
                <b>{m.name}</b><span>{m.desc}</span>
              </label>
            ))}
          </div>
        </fieldset>
      </header>

      <WarningKey />

      {error && <div className="error" role="alert"><Icon name="alert" /><span>Couldn't reach the platform ({error}). Check that the backend is running.</span></div>}

      {targets === null ? <p className="muted">Loading the practice apps…</p> : (
        <ul className="apps">
          {order.map((t) => (
            <AppCard key={t} target={t} info={targetInfo(t)} latest={latest[t]} details={details}
              busy={busy} onStart={() => start(t)} modeName={MODES[mode].name} />
          ))}
        </ul>
      )}

      <section className="panel recent">
        <div className="panel-h">
          <h2>Recent checks</h2>
          <Link to="/scans">See all checks <Icon name="arrow" /></Link>
        </div>
        {scans === null ? <p className="empty">Loading…</p>
          : scans.length === 0 ? <p className="empty"><b>No checks yet.</b>Pick an app above and press “Check this app”.</p>
          : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>App</th><th className="hide-sm">When</th><th>Status</th><th>Result</th></tr></thead>
                <tbody>
                  {scans.slice(0, 5).map((s) => (
                    <tr key={s.scan_id} className="clickable" onClick={() => nav(`/scans/${s.scan_id}`)}>
                      <td><Link to={`/scans/${s.scan_id}`} onClick={(e) => e.stopPropagation()}>{targetInfo(s.target).short}</Link>
                        <span className="muted small"> · {MODES[s.mode]?.name || s.mode}</span></td>
                      <td className="hide-sm muted">{ago(s.started_at || s.created_at)}</td>
                      <td><StatusPill status={s.status} /></td>
                      <td>{RUNNING.has(s.status) ? <span className="muted small">in progress</span>
                        : s.status === 'failed' ? <span className="muted">did not finish</span>
                        : s.confirmed > 0 ? <b>{s.confirmed} confirmed by both checks</b>
                        : <span className="muted">none confirmed</span>}</td>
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

function AppCard({ target, info, latest, details, busy, onStart, modeName }) {
  const any = latest?.any
  const done = latest?.done
  const running = any && RUNNING.has(any.status)
  const d = done && details[done.scan_id]
  const fc = d ? forecast(d) : null
  return (
    <li className={'app app-' + (fc ? fc.level : 'unknown')}>
      <div className="app-top">
        {running ? <span className="warn warn-pending"><Icon name="clock" />Checking now</span>
          : fc ? <WarningBadge level={fc.level} />
          : done ? <span className="warn warn-none"><Icon name="clock" />Reading result…</span>
          : <span className="warn warn-none"><Icon name="info" />Not checked yet</span>}
        {info.heldOut && <span className="tag" title="The platform was not tuned on this app">Surprise test</span>}
      </div>
      <h2>{info.name}</h2>
      <p className="app-what">{info.what}</p>
      {info.why && <p className="app-why">{info.why}</p>}
      <p className="app-tech"><Icon name={info.tech.startsWith('API') ? 'code' : 'globe'} />{info.tech}</p>
      {info.flaws.length > 0 && (
        <div className="app-flaws">
          <h3>Kinds of flaws it has{info.known ? <span> · {info.known} on record</span> : null}</h3>
          <ul>{info.flaws.map((f) => <li key={f}>{f}</li>)}</ul>
        </div>
      )}
      <div className="app-foot">
        <p className="app-last">
          {running ? <>A check started {ago(any.started_at || any.created_at)}. <Link to={`/scans/${any.scan_id}`}>Follow along</Link></>
            : done ? <>Last checked {ago(done.finished_at || done.started_at)}:{' '}
              <b>{done.confirmed > 0 ? `${done.confirmed} ${done.confirmed === 1 ? 'problem' : 'problems'} confirmed` : 'nothing confirmed'}</b>.{' '}
              <Link to={`/scans/${done.scan_id}`}>See the result</Link></>
            : 'No result yet.'}
        </p>
        <button className="btn" onClick={onStart} disabled={!!busy || running}
          aria-label={`Check ${info.short} with the ${modeName.toLowerCase()}`}>
          <Icon name="play" />{busy === target ? 'Starting…' : running ? 'Check running' : 'Check this app'}
        </button>
      </div>
    </li>
  )
}
