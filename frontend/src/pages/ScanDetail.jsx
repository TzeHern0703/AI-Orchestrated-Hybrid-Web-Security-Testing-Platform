import React, { useCallback, useEffect, useMemo, useState } from 'react'
import { useParams, Link, useSearchParams } from 'react-router-dom'
import { getScan, getWire, pcapUrl, cancelScan } from '../api.js'
import {
  PipelineFlow, SeverityTable, TypeBars, FpReduction, CorrelationGraph, Methodology,
  FindingDrawer, useDrawer, AiTerminal, TrafficView, WireView, ResultReport,
} from '../components/viz.jsx'
import Hepu from '../components/Hepu.jsx'
import Icon from '../components/Icon.jsx'
import ReportView from '../components/ReportView.jsx'
import { buildReport } from '../report.js'
import { StatusPill, Flag, took, TARGET_INFO, MODE_INFO } from './ScansList.jsx'

const RUNNING = new Set(['queued', 'running'])
const BUCKETS = [
  ['confirmed', 'Found at runtime AND in the source code: a real, cross-checked vulnerability.'],
  ['blackbox_only', 'Seen while attacking the running app, with no matching source code.'],
  ['whitebox_only', 'Flagged in the source code but never reached at runtime (possible false alarm).'],
]
const TABS = [
  ['report', 'Report', 'Plain language: the verdict, what an attacker could do, the proof, and how to fix it — with the technical detail available but secondary.'],
  ['overview', 'Overview', 'The result report: every vulnerability class, the evidence from each side, and which were confirmed.'],
  ['console', 'Live console', 'Step by step: what the commander decided, the exact command it ran, and what came back.'],
  ['correlation', 'Correlation', 'The core idea: matching runtime attacks to the source code that caused them.'],
  ['traffic', 'Traffic', 'What actually crossed the network to the target (captured packets) and the request behind each finding.'],
  ['findings', 'Findings', 'Every individual result from every tool. Click a row to see its evidence.'],
  ['method', 'Methodology', 'The exact commands each tool ran, and how the file-to-endpoint bridges compared.'],
]

export function locator(f) {
  if (f.endpoint) return f.endpoint + (f.http_param ? ' (' + f.http_param + ')' : '')
  if (f.file_path) return f.file_path + (f.line_no ? ':' + f.line_no : '')
  if (f.service) return f.service
  return '—'
}

// Long paths may wrap only after a slash, never mid-word.
export function breakable(s) {
  return String(s).split('/').map((part, i, a) => (
    <React.Fragment key={i}>{part}{i < a.length - 1 && <>/<wbr /></>}</React.Fragment>
  ))
}

// Findings you have opened stay marked, so a walkthrough leaves its own trail.
function useSeen(scanId) {
  const key = 'seen:' + scanId
  const [seen, setSeen] = useState(() => {
    try { return new Set(JSON.parse(localStorage.getItem(key) || '[]')) } catch { return new Set() }
  })
  const mark = useCallback((fid) => setSeen((s) => {
    if (s.has(fid)) return s
    const n = new Set(s); n.add(fid)
    try { localStorage.setItem(key, JSON.stringify([...n])) } catch { /* storage blocked */ }
    return n
  }), [key])
  return [seen, mark]
}

function fmtTime(iso) {
  if (!iso) return '—'
  const d = new Date(iso)
  return d.toLocaleDateString([], { day: 'numeric', month: 'short' }) + ', ' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

export default function ScanDetail() {
  const { id } = useParams()
  const [params, setParams] = useSearchParams()
  const tab = TABS.some(([k]) => k === params.get('tab')) ? params.get('tab') : 'report'
  const setTab = (k) => setParams(k === 'report' ? {} : { tab: k }, { replace: true })
  const [scan, setScan] = useState(null)
  const [error, setError] = useState(null)
  const [hepuOpen, setHepuOpen] = useState(false)
  const [canceling, setCanceling] = useState(false)
  const drawer = useDrawer()
  const [seen, markSeen] = useSeen(id)
  const openFinding = (f) => { markSeen(f.id); drawer.open(f) }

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
  const report = useMemo(() => buildReport(scan), [scan])
  if (error) return <div className="page"><div className="error" role="alert"><Icon name="alert" /><span>Couldn't load this scan ({error}). <Link to="/">Back to all scans</Link></span></div></div>
  if (!scan) return <div className="page"><p className="muted">Loading the report…</p></div>

  const cs = scan.correlation_summary || { by_status: {}, by_type: {} }
  const corrOf = (b) => (scan.correlations || []).filter((c) => c.status === b)
  const confirmed = cs.by_status.confirmed || 0
  const high = scan.findings.filter((f) => f.severity === 'high' || f.severity === 'critical').length
  const toolsRun = (scan.tool_runs || []).filter((r) => r.tool !== 'correlation').length
  const running = RUNNING.has(scan.status)
  const targetName = TARGET_INFO[scan.target]?.name || scan.target
  const modeName = scan.mode === 'ai' ? 'AI commander' : 'Fixed pipeline'

  return (
    <div className={'page' + (hepuOpen ? ' page-with-hepu' : '')}>
      <div className="crumbs"><Link to="/"><Icon name="back" /> All scans</Link></div>

      <header className="page-head">
        <div>
          <h1>{targetName}: result report</h1>
          <p className="lead">
            {modeName}
            {scan.started_at ? ' · started ' + new Date(scan.started_at).toLocaleString() : ''}
            {took(scan.started_at, scan.finished_at) ? ' · took ' + took(scan.started_at, scan.finished_at) : ''}
          </p>
        </div>
        <div className="head-actions">
          <StatusPill status={scan.status} />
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

      <dl className="req">
        <div><dt>Scan</dt><dd className="mono">{String(scan.scan_id).slice(0, 8)}</dd></div>
        <div><dt>Target</dt><dd>{targetName}</dd></div>
        <div><dt>Mode</dt><dd>{MODE_INFO[scan.mode]?.name || scan.mode}</dd></div>
        <div><dt>Collected</dt><dd>{fmtTime(scan.started_at)}</dd></div>
        <div><dt>Reported</dt><dd>{running ? 'in progress' : fmtTime(scan.finished_at)}</dd></div>
        <div><dt>Tools run</dt><dd>{toolsRun}</dd></div>
      </dl>

      {running && <div className="banner"><span className="pulse" aria-hidden />Scan in progress. This report updates live, and Hepu can tell you what's happened so far.</div>}
      {scan.error && <div className="error" role="alert"><Icon name="alert" /><span>Scan error: {scan.error}</span></div>}

      <div className="kpis">
        <Kpi label="Confirmed vulnerabilities" value={confirmed} hint={`of ${scan.findings.length} raw findings · runtime + source agree`} highlight />
        <Kpi label="Findings" value={scan.findings.length} hint={`${high} high severity`} />
        <Kpi label="Runtime only" value={cs.by_status.blackbox_only || 0} hint="no source match" />
        <Kpi label="Source only" value={cs.by_status.whitebox_only || 0} hint="not reached at runtime" />
        <Kpi label="Requests on the wire" value={wire && !wire.error ? wire.http_requests.toLocaleString() : '—'} hint="HTTP requests captured" />
      </div>

      <PipelineFlow toolRuns={scan.tool_runs} running={running} />

      <nav className="tabs" role="tablist" aria-label="Report sections">
        {TABS.map(([k, label]) => (
          <button key={k} role="tab" aria-selected={tab === k} className={'tab' + (tab === k ? ' tab-on' : '')}
            onClick={() => setTab(k)}>{label}</button>
        ))}
      </nav>
      <p className="tab-help">{TABS.find(([k]) => k === tab)[2]}</p>

      {tab === 'report' && <ReportView report={report} running={running} onOpenFinding={openFinding} byId={byId} />}

      {tab === 'overview' && (
        <>
          <section className="sheet">
            <div className="sec">
              <div className="sec-h"><h2>Result report</h2><span className="muted">each vulnerability class, with the evidence from each side</span></div>
              <ResultReport correlations={scan.correlations || []} byId={byId} onOpen={openFinding} seen={seen} running={running} />
            </div>
            <div className="sec interp">
              <div className="sec-h"><h2>Interpretation</h2></div>
              <div className="sec-b">
                <p>
                  {toolsRun} tools {running ? 'have run' : 'ran'} against <b>{scan.target}</b> and reported{' '}
                  <b>{scan.findings.length} findings</b> ({high} high severity). Most findings are informational.{' '}
                  {confirmed > 0
                    ? <><b className="ok-text">{confirmed} {confirmed === 1 ? 'was' : 'were'} confirmed</b> as real vulnerabilities, because the attack worked at runtime <i>and</i> the vulnerable code was found in the source.</>
                    : running ? 'Correlation runs at the end, after every tool has finished.' : 'Nothing was confirmed by both runtime and source.'}
                </p>
                <button className="btn-ghost" onClick={() => setHepuOpen(true)}>Ask Hepu to explain it</button>
              </div>
            </div>
          </section>
          <section className="sheet">
            <div className="sec">
              <div className="sec-h"><h2>False-positive reduction</h2><span className="muted">raw results → confirmed, per type</span></div>
              <div className="sec-b"><FpReduction summary={cs} /></div>
            </div>
            <div className="sec">
              <div className="sec-h"><h2>Confirmed links</h2><span className="muted">runtime endpoint ↔ source line</span></div>
              <div className="sec-b"><CorrelationGraph correlations={scan.correlations || []} /></div>
            </div>
            <div className="sec sec-cols">
              <div className="sec">
                <div className="sec-h"><h2>By severity</h2></div>
                <div className="sec-b"><SeverityTable findings={scan.findings} /></div>
              </div>
              <div className="sec">
                <div className="sec-h"><h2>By type</h2></div>
                <div className="sec-b"><TypeBars findings={scan.findings} /></div>
              </div>
            </div>
            <p className="signoff">
              <span>Reported by the correlation engine{scan.bridge_comparison?.primary ? ' · bridge ' + scan.bridge_comparison.primary : ''} · rule-based confidence</span>
              <span>{running ? 'Report in progress' : 'End of report'}</span>
            </p>
          </section>
        </>
      )}

      {tab === 'console' && <AiTerminal scan={scan} wire={wire} />}

      {tab === 'correlation' && (
        <section className="sheet">
          <div className="sec">
            <div className="sec-h"><h2>Confirmed links</h2><span className="muted">runtime endpoint ↔ source line</span></div>
            <div className="sec-b"><CorrelationGraph correlations={scan.correlations || []} /></div>
          </div>
          <div className="sec buckets">
            {BUCKETS.map(([b, desc]) => (
              <div key={b} className={'sec bucket bucket-' + b}>
                <div className="sec-h"><h3><Flag status={b} /> <span className="count">{corrOf(b).length}</span></h3></div>
                <div className="sec-b">
                  <p className="muted small">{desc}</p>
                  {corrOf(b).map((c) => (
                    <div key={c.id} className="corr">
                      <div className="corr-head"><span className="type">{c.type}</span><span className="conf">confidence {c.confidence}</span></div>
                      <div className="loc">{c.endpoint || ''}{c.file_path ? ' ↔ ' + c.file_path + ':' + c.line_no : ''}</div>
                      <div className="rationale">{c.rationale}</div>
                      <ul className="grouped">
                        {c.finding_ids.map((fid) => byId[fid]).filter(Boolean).map((f) => (
                          <li key={f.id} className={'clickable' + (seen.has(f.id) ? ' seen' : '')} onClick={() => openFinding(f)}>
                            <span className={'src src-' + f.source}>{f.source}</span>
                            <span className="gtool">{f.tool}</span> <span className="gloc">{breakable(locator(f))}</span></li>
                        ))}
                      </ul>
                    </div>
                  ))}
                  {corrOf(b).length === 0 && <p className="muted small">None in this scan.</p>}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {tab === 'traffic' && (
        <section className="sheet">
          <div className="sec">
            <div className="sec-h"><h2>On the wire</h2><span className="muted">captured by the sniffer on the target's own network interface</span></div>
            <div className="sec-b"><WireView wire={wire} pcapHref={pcapUrl(scan.scan_id)} /></div>
          </div>
          <div className="sec">
            <div className="sec-h"><h2>Per finding</h2><span className="muted">the attack request behind each finding, rebuilt from tool evidence</span></div>
            <div className="sec-b"><TrafficView scan={scan} /></div>
          </div>
        </section>
      )}

      {tab === 'findings' && <FindingsTable findings={scan.findings} onOpen={openFinding} seen={seen} />}

      {tab === 'method' && (
        <section className="sheet">
          <div className="sec">
            <div className="sec-h"><h2>Commands</h2><span className="muted">exactly what each tool ran</span></div>
            <div className="sec-b"><Methodology toolRuns={scan.tool_runs} /></div>
          </div>
          {scan.bridge_comparison && scan.bridge_comparison.bridges && (
            <div className="sec">
              <div className="sec-h"><h2>Bridge comparison</h2><span className="muted">two ways of mapping source files to endpoints</span></div>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Bridge</th><th className="num">Confirmed</th><th className="num">Build</th><th className="num">Correlate</th></tr></thead>
                  <tbody>
                    {Object.entries(scan.bridge_comparison.bridges).map(([name, info]) => (
                      <tr key={name}>
                        <td><b>{name}</b>{name === scan.bridge_comparison.primary ? <span className="muted"> (primary)</span> : ''}</td>
                        <td className="num"><b>{info.confirmed_count}</b></td>
                        <td className="num muted">{info.timing_ms && info.timing_ms.build_ms} ms</td>
                        <td className="num muted">{info.timing_ms && info.timing_ms.correlate_ms} ms</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </section>
      )}

      <FindingDrawer finding={drawer.finding} onClose={drawer.close} />
      <Hepu scan={scan} open={hepuOpen} onClose={() => setHepuOpen(false)} />
    </div>
  )
}

function FindingsTable({ findings, onOpen, seen }) {
  const [tool, setTool] = useState('')
  const [type, setType] = useState('')
  const [q, setQ] = useState('')
  const tools = [...new Set(findings.map((f) => f.tool))].sort()
  const types = [...new Set(findings.map((f) => f.type))].sort()
  const needle = q.trim().toLowerCase()
  const rows = findings.filter((f) => (!tool || f.tool === tool) && (!type || f.type === type)
    && (!needle || locator(f).toLowerCase().includes(needle) || f.type.includes(needle)))
  return (
    <section className="sheet">
      <div className="filters">
        <label>Tool <select value={tool} onChange={(e) => setTool(e.target.value)}>
          <option value="">all</option>{tools.map((t) => <option key={t}>{t}</option>)}</select></label>
        <label>Type <select value={type} onChange={(e) => setType(e.target.value)}>
          <option value="">all</option>{types.map((t) => <option key={t}>{t}</option>)}</select></label>
        <label className="grow">Search <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="endpoint, file or type…" /></label>
        <span className="muted small count-note">{rows.length} of {findings.length} · {findings.filter((f) => seen.has(f.id)).length} viewed</span>
      </div>
      <div className="table-wrap">
        <table>
          <thead><tr><th>Tool</th><th>Type</th><th>Severity</th><th>Where</th><th className="hide-sm"><span className="sr-only">Viewed</span></th></tr></thead>
          <tbody>
            {rows.map((f) => (
              <tr key={f.id} className={'clickable' + (seen.has(f.id) ? ' seen' : '')} onClick={() => onOpen(f)}
                tabIndex={0} onKeyDown={(e) => { if (e.key === 'Enter') onOpen(f) }}>
                <td>{f.tool}</td><td>{f.type}</td>
                <td><span className={'sev sev-' + f.severity}>{f.severity}</span></td>
                <td className="small mono">{locator(f)}</td>
                <td className="hide-sm">{seen.has(f.id) && <span className="seen-mark"><Icon name="eye" />viewed</span>}</td>
              </tr>
            ))}
            {rows.length === 0 && <tr><td colSpan={5} className="muted">No findings match these filters.</td></tr>}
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
