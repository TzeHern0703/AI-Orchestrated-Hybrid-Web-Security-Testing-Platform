import React, { useEffect, useMemo, useState } from 'react'
import { useParams, Link, useSearchParams } from 'react-router-dom'
import { getScan, getWire, pcapUrl, cancelScan } from '../api.js'
import {
  PipelineFlow, SeverityDonut, TypeBars, FpReduction, CorrelationGraph, Methodology,
  FindingDrawer, useDrawer, AiTerminal, TrafficView, WireView,
} from '../components/viz.jsx'
import Hepu from '../components/Hepu.jsx'
import { StatusPill, took } from './ScansList.jsx'

const RUNNING = new Set(['queued', 'running'])
const BUCKETS = [
  ['confirmed', 'Confirmed', 'Found at runtime AND in the source code: a real, cross-checked vulnerability.'],
  ['blackbox_only', 'Runtime only', 'Seen while attacking the running app, with no matching source code.'],
  ['whitebox_only', 'Source only', 'Flagged in the source code but never reached at runtime (possible false alarm).'],
]
const TABS = [
  ['overview', 'Overview', 'The big picture: what was found, and how much of it was confirmed.'],
  ['console', 'Live console', 'Step by step: what the commander decided, the exact command it ran, and what came back.'],
  ['correlation', 'Correlation', 'The core idea: matching runtime attacks to the source code that caused them.'],
  ['traffic', 'Traffic', 'What actually crossed the network to the target (captured packets) and the request behind each finding.'],
  ['findings', 'Findings', 'Every individual result from every tool. Click a row to see its evidence.'],
  ['method', 'Methodology', 'The exact commands each tool ran, and how the file-to-endpoint bridges compared.'],
]

function locator(f) {
  if (f.endpoint) return f.endpoint + (f.http_param ? ' (' + f.http_param + ')' : '')
  if (f.file_path) return f.file_path + (f.line_no ? ':' + f.line_no : '')
  if (f.service) return f.service
  return '—'
}

export default function ScanDetail() {
  const { id } = useParams()
  const [params, setParams] = useSearchParams()
  const tab = TABS.some(([k]) => k === params.get('tab')) ? params.get('tab') : 'overview'
  const setTab = (k) => setParams(k === 'overview' ? {} : { tab: k }, { replace: true })
  const [scan, setScan] = useState(null)
  const [error, setError] = useState(null)
  const [hepuOpen, setHepuOpen] = useState(false)
  const [canceling, setCanceling] = useState(false)
  const drawer = useDrawer()

  async function cancel() {
    if (!window.confirm('Cancel this scan? Findings from tools that already finished are kept.')) return
    setCanceling(true); setError(null)
    try {
      await cancelScan(id)
      setScan(await getScan(id)) // reflect the new status immediately
    } catch (e) { setError(e.message) } finally { setCanceling(false) }
  }

  useEffect(() => {
    let timer
    const load = () => getScan(id).then((s) => {
      setScan(s)
      if (RUNNING.has(s.status)) timer = setTimeout(load, 4000) // poll while running
    }).catch((e) => setError(e.message))
    load()
    return () => clearTimeout(timer)
  }, [id])

  // Real captured traffic: refresh every 10s while running, once more when it finishes.
  const [wire, setWire] = useState(null)
  const scanStatus = scan?.status
  useEffect(() => {
    if (!scanStatus || scanStatus === 'queued') return undefined
    let alive = true
    const load = () => getWire(id).then((w) => alive && setWire(w))
      .catch((e) => alive && setWire({ error: e.message }))
    load()
    const t = RUNNING.has(scanStatus) ? setInterval(load, 10000) : null
    return () => { alive = false; if (t) clearInterval(t) }
  }, [id, scanStatus])

  const byId = useMemo(() => Object.fromEntries((scan?.findings || []).map((f) => [f.id, f])), [scan])
  if (error) return <div className="page"><div className="error">Error: {error}</div></div>
  if (!scan) return <div className="page"><p className="muted">Loading…</p></div>

  const cs = scan.correlation_summary || { by_status: {}, by_type: {} }
  const corrOf = (b) => (scan.correlations || []).filter((c) => c.status === b)
  const confirmed = cs.by_status.confirmed || 0
  const high = scan.findings.filter((f) => f.severity === 'high' || f.severity === 'critical').length
  const toolsRun = (scan.tool_runs || []).filter((r) => r.tool !== 'correlation').length
  const running = RUNNING.has(scan.status)

  return (
    <div className={'page' + (hepuOpen ? ' page-with-hepu' : '')}>
      <div className="crumbs"><Link to="/">← All scans</Link></div>

      <header className="page-head">
        <div>
          <h1>{scan.target} <StatusPill status={scan.status} /></h1>
          <p className="lead">
            {scan.mode === 'ai' ? 'AI commander' : 'Fixed pipeline'}
            {scan.started_at ? ' · started ' + new Date(scan.started_at).toLocaleString() : ''}
            {took(scan.started_at, scan.finished_at) ? ' · took ' + took(scan.started_at, scan.finished_at) : ''}
          </p>
        </div>
        <div style={{ display: 'flex', gap: '.5rem', alignItems: 'center' }}>
          {running && (
            <button className="btn btn-ghost" onClick={cancel} disabled={canceling}>
              {canceling ? 'Cancelling…' : 'Cancel scan'}
            </button>
          )}
          <button className="btn btn-hepu" onClick={() => setHepuOpen((o) => !o)}>
            <span className="hepu-avatar sm" aria-hidden>H</span> {hepuOpen ? 'Close Hepu' : 'Ask Hepu'}
          </button>
        </div>
      </header>

      {running && <div className="banner">Scan in progress. This page updates live, and Hepu can tell you what's happened so far.</div>}
      {scan.error && <div className="error">Scan error: {scan.error}</div>}

      <div className="kpis">
        <Kpi label="Findings" value={scan.findings.length} hint={`${high} high severity`} />
        <Kpi label="Confirmed vulnerabilities" value={confirmed} hint="runtime + source agree" highlight />
        <Kpi label="Runtime only" value={cs.by_status.blackbox_only || 0} hint="no source match" />
        <Kpi label="Source only" value={cs.by_status.whitebox_only || 0} hint="not reached at runtime" />
        <Kpi label="Requests on the wire" value={wire && !wire.error ? wire.http_requests.toLocaleString() : '—'} hint="captured packets" />
      </div>

      <PipelineFlow toolRuns={scan.tool_runs} />

      <nav className="tabs" role="tablist">
        {TABS.map(([k, label]) => (
          <button key={k} role="tab" aria-selected={tab === k} className={'tab' + (tab === k ? ' tab-on' : '')}
            onClick={() => setTab(k)}>{label}</button>
        ))}
      </nav>
      <p className="tab-help">{TABS.find(([k]) => k === tab)[2]}</p>

      {tab === 'overview' && (
        <>
          <section className="card in-short">
            <h2>In short</h2>
            <p>
              {toolsRun} tools {running ? 'have run' : 'ran'} against <b>{scan.target}</b> and reported{' '}
              <b>{scan.findings.length} findings</b> ({high} high severity). Most findings are informational.{' '}
              {confirmed > 0
                ? <><b className="ok-text">{confirmed} {confirmed === 1 ? 'was' : 'were'} confirmed</b> as real vulnerabilities, because the attack worked at runtime <i>and</i> the vulnerable code was found in the source.</>
                : running ? 'Correlation runs at the end, after every tool has finished.' : 'Nothing was confirmed by both runtime and source.'}
            </p>
            <button className="btn-ghost" onClick={() => setHepuOpen(true)}>Ask Hepu to explain it →</button>
          </section>
          <div className="grid-2">
            <section className="card">
              <h2>By severity</h2>
              <SeverityDonut findings={scan.findings} />
            </section>
            <section className="card">
              <h2>By type</h2>
              <TypeBars findings={scan.findings} />
            </section>
          </div>
          <section className="card">
            <h2>False-positive reduction <span className="muted small">raw results → confirmed, per type</span></h2>
            <FpReduction summary={cs} />
          </section>
          <section className="card">
            <h2>Confirmed links <span className="muted small">runtime endpoint ↔ source line</span></h2>
            <CorrelationGraph correlations={scan.correlations || []} />
          </section>
        </>
      )}

      {tab === 'console' && (
        <section className="card"><AiTerminal scan={scan} wire={wire} /></section>
      )}

      {tab === 'correlation' && (
        <>
          <section className="card">
            <h2>Confirmed links</h2>
            <CorrelationGraph correlations={scan.correlations || []} />
          </section>
          <div className="buckets">
            {BUCKETS.map(([b, title, desc]) => (
              <section key={b} className={'card bucket bucket-' + b}>
                <h3>{title} <span className="count">{corrOf(b).length}</span></h3>
                <p className="muted small">{desc}</p>
                {corrOf(b).map((c) => (
                  <div key={c.id} className="corr">
                    <div className="corr-head"><span className="type">{c.type}</span><span className="conf">confidence {c.confidence}</span></div>
                    <div className="loc">{c.endpoint || ''}{c.file_path ? ' ↔ ' + c.file_path + ':' + c.line_no : ''}</div>
                    <div className="rationale">{c.rationale}</div>
                    <ul className="grouped">
                      {c.finding_ids.map((fid) => byId[fid]).filter(Boolean).map((f) => (
                        <li key={f.id} className="clickable" onClick={() => drawer.open(f)}>
                          <span className={'src src-' + f.source}>{f.source}</span>
                          <span className="gtool">{f.tool}</span> {locator(f)}</li>
                      ))}
                    </ul>
                  </div>
                ))}
                {corrOf(b).length === 0 && <p className="muted small">none</p>}
              </section>
            ))}
          </div>
        </>
      )}

      {tab === 'traffic' && (
        <>
          <section className="card">
            <h2>On the wire <span className="muted small">captured by the sniffer on the target's own network interface</span></h2>
            <WireView wire={wire} pcapHref={pcapUrl(scan.scan_id)} />
          </section>
          <section className="card">
            <h2>Per finding <span className="muted small">the attack request behind each finding, rebuilt from tool evidence</span></h2>
            <TrafficView scan={scan} />
          </section>
        </>
      )}

      {tab === 'findings' && <FindingsTable findings={scan.findings} onOpen={drawer.open} />}

      {tab === 'method' && (
        <>
          <section className="card">
            <h2>Commands</h2>
            <Methodology toolRuns={scan.tool_runs} />
          </section>
          {scan.bridge_comparison && scan.bridge_comparison.bridges && (
            <section className="card">
              <h2>Bridge comparison <span className="muted small">two ways of mapping source files to endpoints</span></h2>
              <table>
                <thead><tr><th>Bridge</th><th>Confirmed</th><th>Build</th><th>Correlate</th></tr></thead>
                <tbody>
                  {Object.entries(scan.bridge_comparison.bridges).map(([name, info]) => (
                    <tr key={name}>
                      <td>{name}{name === scan.bridge_comparison.primary ? ' (primary)' : ''}</td>
                      <td className="ok-text"><b>{info.confirmed_count}</b></td>
                      <td className="muted">{info.timing_ms && info.timing_ms.build_ms}ms</td>
                      <td className="muted">{info.timing_ms && info.timing_ms.correlate_ms}ms</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}
        </>
      )}

      <FindingDrawer finding={drawer.finding} onClose={drawer.close} />
      {!hepuOpen && (
        <button className="hepu-fab" onClick={() => setHepuOpen(true)} aria-label="Ask Hepu">
          <span className="hepu-avatar" aria-hidden>H</span><span>Ask Hepu</span>
        </button>
      )}
      <Hepu scan={scan} open={hepuOpen} onClose={() => setHepuOpen(false)} />
    </div>
  )
}

function FindingsTable({ findings, onOpen }) {
  const [tool, setTool] = useState('')
  const [type, setType] = useState('')
  const [q, setQ] = useState('')
  const tools = [...new Set(findings.map((f) => f.tool))].sort()
  const types = [...new Set(findings.map((f) => f.type))].sort()
  const needle = q.trim().toLowerCase()
  const rows = findings.filter((f) => (!tool || f.tool === tool) && (!type || f.type === type)
    && (!needle || locator(f).toLowerCase().includes(needle) || f.type.includes(needle)))
  return (
    <section className="card">
      <div className="filters">
        <label>Tool <select value={tool} onChange={(e) => setTool(e.target.value)}>
          <option value="">all</option>{tools.map((t) => <option key={t}>{t}</option>)}</select></label>
        <label>Type <select value={type} onChange={(e) => setType(e.target.value)}>
          <option value="">all</option>{types.map((t) => <option key={t}>{t}</option>)}</select></label>
        <label className="grow">Search <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="endpoint, file or type…" /></label>
        <span className="muted small">{rows.length} of {findings.length}</span>
      </div>
      <div className="table-wrap">
        <table>
          <thead><tr><th>Tool</th><th>Type</th><th>Severity</th><th>Where</th></tr></thead>
          <tbody>
            {rows.map((f) => (
              <tr key={f.id} className="clickable" onClick={() => onOpen(f)}>
                <td>{f.tool}</td><td>{f.type}</td>
                <td><span className={'sev sev-' + f.severity}>{f.severity}</span></td>
                <td className="small mono">{locator(f)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

function Kpi({ label, value, hint, highlight }) {
  return (
    <div className={'kpi' + (highlight ? ' kpi-hi' : '')}>
      <div className="kpi-v">{value}</div>
      <div className="kpi-l">{label}</div>
      {hint && <div className="kpi-h">{hint}</div>}
    </div>
  )
}
