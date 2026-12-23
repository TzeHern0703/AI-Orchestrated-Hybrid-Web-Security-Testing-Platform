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
import FlagRun from '../components/FlagRun.jsx'
import { WarningBanner, ImpactMatrix } from '../components/Forecast.jsx'
import { buildReport } from '../report.js'
import { forecast } from '../forecast.js'
import { targetInfo, MODES } from '../targets.js'
import { plainKind } from '../watch.js'
import { StatusPill, took } from './ScansList.jsx'

const RUNNING = new Set(['queued', 'running'])
const cap = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : s)
// [key, label, help, technical?] The plain tabs come first; the technical ones follow a divider.
const TABS = [
  ['flag', 'Watch the attack', 'Watch the AI run this check as it happened — each tool it used, what it found, and the moment a vulnerability is confirmed by both sides. Replay it, or follow a running check live.'],
  ['details', 'Details', 'The verdict, the warning matrix, and each confirmed problem in plain words: what an attacker could do, the proof, where it is and how to fix it.'],
  ['console', 'Step by step', 'What the check did, in order: why each step was chosen, what ran, and what it found.'],
  ['overview', 'Full results', 'Every kind of problem found, the evidence from each side, and which ones both checks agreed on.'],
  ['correlation', 'Cross-check', 'How attacks on the running app were matched to the code that caused them.', true],
  ['traffic', 'Network traffic', 'What actually crossed the network to the app (captured packets), and the request behind each finding.', true],
  ['findings', 'Every finding', 'Every individual result from every tool. Select a row to see its evidence.', true],
  ['method', 'Commands', 'The exact commands each tool ran, and how the two code-to-page mapping methods compared.', true],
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
  const tab = TABS.some(([k]) => k === params.get('tab')) ? params.get('tab') : 'flag'
  const setTab = (k) => setParams(k === 'flag' ? {} : { tab: k }, { replace: true })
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
  const fc = useMemo(() => forecast(scan), [scan])
  if (error) return <div className="page"><div className="error" role="alert"><Icon name="alert" /><span>Couldn't load this check ({error}). <Link to="/scans">Back to all checks</Link></span></div></div>
  if (!scan) return <div className="page"><p className="muted">Loading the result…</p></div>

  const cs = scan.correlation_summary || { by_status: {}, by_type: {} }
  const corrOf = (b) => (scan.correlations || []).filter((c) => c.status === b)
  const confirmed = cs.by_status.confirmed || 0
  const high = scan.findings.filter((f) => f.severity === 'high' || f.severity === 'critical').length
  const toolsRun = (scan.tool_runs || []).filter((r) => r.tool !== 'correlation').length
  const running = RUNNING.has(scan.status)
  const info = targetInfo(scan.target)
  const modeName = MODES[scan.mode]?.name || scan.mode
  const tookStr = took(scan.started_at, scan.finished_at)
  // One unit on this page: findings (raw tool results) are grouped into issues (correlations);
  // an issue is either confirmed by both checks or not confirmed.
  const notConfirmed = fc.total - confirmed
  const a = fc.counts.amber
  const headline = running || report.vulns.length ? report.headline
    : 'Nothing was confirmed by both checks. ' + (a
      ? `${a} serious ${a === 1 ? 'alert was' : 'alerts were'} seen while attacking and ${a === 1 ? 'is' : 'are'} worth checking by hand.`
      : fc.total ? `${fc.total} lower-priority ${fc.total === 1 ? 'issue was' : 'issues were'} noted, none proven from both sides.`
      : 'The checks raised nothing.')
  const showVuln = (i) => {
    setTab('details')
    setTimeout(() => document.getElementById('vuln-' + i)?.scrollIntoView?.({ behavior: 'smooth', block: 'start' }), 60)
  }

  return (
    <div className={'page' + (hepuOpen ? ' page-with-hepu' : '')}>
      <div className="crumbs"><Link to="/"><Icon name="back" /> Apps</Link><span aria-hidden>/</span><Link to="/scans">All checks</Link></div>

      <header className="page-head">
        <div>
          <h1>{info.name} check</h1>
          <p className="lead">
            {modeName}{scan.started_at ? ' · started ' + fmtTime(scan.started_at) : ''}{tookStr ? ' · took ' + tookStr : ''}
          </p>
        </div>
        <div className="head-actions">
          <StatusPill status={scan.status} />
          {running && (
            <button className="btn btn-ghost" onClick={cancel} disabled={canceling}>
              {canceling ? 'Cancelling…' : 'Cancel check'}
            </button>
          )}
          <button className="btn btn-hepu" onClick={() => setHepuOpen((o) => !o)}>
            <span className="hepu-avatar sm" aria-hidden>H</span> {hepuOpen ? 'Close Hepu' : 'Ask Hepu'}
          </button>
        </div>
      </header>

      {scan.error && <div className="error" role="alert"><Icon name="alert" /><span>Something went wrong: {scan.error}</span></div>}

      <nav className="tabs" role="tablist" aria-label="Result sections">
        {TABS.map(([k, label, , technical], i) => (
          <React.Fragment key={k}>
            {technical && !TABS[i - 1][3] && <span className="tab-group" aria-hidden>Technical</span>}
            <button role="tab" aria-selected={tab === k} className={'tab' + (tab === k ? ' tab-on' : '') + (technical ? ' tab-tech' : '')}
              onClick={() => setTab(k)}>{label}</button>
          </React.Fragment>
        ))}
      </nav>
      <p className="tab-help">{TABS.find(([k]) => k === tab)[2]}</p>

      {tab === 'flag' && <FlagRun scan={scan} report={report} fc={fc} />}

      {tab === 'details' && (
        <>
          <WarningBanner level={fc.level} headline={headline}
            actions={!running && <button className="btn btn-ghost print-btn" onClick={() => window.print()}><Icon name="download" /> Print / Save as PDF</button>}>
            <dl className="facts">
              <div><dt>Findings collected</dt><dd>{scan.findings.length}</dd></div>
              <div><dt>Grouped into issues</dt><dd>{fc.total}</dd></div>
              <div className="facts-key"><dt>Confirmed by both checks</dt><dd>{confirmed}</dd></div>
              <div><dt>Not confirmed</dt><dd>{notConfirmed}</dd></div>
            </dl>
            <p className="facts-aside">{wire && !wire.error && wire.http_requests
              ? <><b>{wire.http_requests.toLocaleString()}</b> requests were sent to the app during this check (captured on its network).</>
              : 'The network capture for this check is no longer available, so the number of requests sent is not recorded.'}</p>
            {running && <p className="banner-live"><span className="pulse" aria-hidden />This page updates as the check runs. Hepu can tell you what has happened so far.</p>}
          </WarningBanner>

          <div className="glance">
            <section className="panel">
              <div className="panel-h"><h2>Where everything landed</h2><span className="muted">{fc.total} {fc.total === 1 ? 'issue' : 'issues'}, by how sure and how bad</span></div>
              <div className="panel-b"><ImpactMatrix fc={fc} onOpen={openFinding} byId={byId} /></div>
            </section>
            <section className="panel">
              <div className="panel-h"><h2>What we found</h2></div>
              <div className="panel-b found">
                {report.vulns.length > 0 ? (
                  <ol className="found-list">
                    {report.vulns.map((v, i) => (
                      <li key={i}>
                        <button type="button" className="found-item" onClick={() => showVuln(i)}>
                          <b>{v.plain} <span className="tech-name">({v.name})</span></b>
                          <span>An attacker could {v.verdict}.</span>
                          {v.endpoint && <code>{v.endpoint}</code>}
                        </button>
                      </li>
                    ))}
                  </ol>
                ) : (
                  <p className="found-none">{running ? 'Results appear here once every step has run and both sides are cross-checked.'
                    : 'Nothing was confirmed by both checks.'}</p>
                )}
                {!running && (
                  <ul className="found-notes">
                    {notConfirmed > 0 && <li><Icon name="shield" /><span><b>{notConfirmed}</b> other {notConfirmed === 1 ? 'issue was' : 'issues were'} not confirmed by both checks, so {notConfirmed === 1 ? 'it is' : 'they are'} set aside as lower priority:{' '}
                      {cs.by_status.blackbox_only || 0} seen while attacking only, {cs.by_status.whitebox_only || 0} in the code only.</span></li>}
                    {!report.vulns.length && a > 0 && <li><Icon name="alert" /><span><b>{a}</b> amber {a === 1 ? 'warning is' : 'warnings are'} worth checking by hand. Select the amber squares to see {a === 1 ? 'it' : 'them'}.</span></li>}
                  </ul>
                )}
              </div>
            </section>
          </div>

          <PipelineFlow toolRuns={scan.tool_runs} running={running} />

          <ReportView report={report} running={running} onOpenFinding={openFinding} byId={byId} notConfirmed={notConfirmed} />
        </>
      )}

      {tab === 'overview' && (
        <>
          <section className="sheet">
            <div className="sec">
              <div className="sec-h"><h2>All results</h2><span className="muted">each kind of problem, with the evidence from each side</span></div>
              <ResultReport correlations={scan.correlations || []} byId={byId} onOpen={openFinding} seen={seen} running={running} />
            </div>
            <div className="sec interp">
              <div className="sec-h"><h2>What this means</h2></div>
              <div className="sec-b">
                <p>
                  {toolsRun} tools {running ? 'have run' : 'ran'} against <b>{info.short}</b> and reported{' '}
                  <b>{scan.findings.length} findings</b> ({high} high severity). Most findings are informational.{' '}
                  {confirmed > 0
                    ? <><b className="ok-text">{confirmed} {confirmed === 1 ? 'was' : 'were'} confirmed</b> as real problems, because the attack worked on the running app <i>and</i> the faulty code was found.</>
                    : running ? 'The cross-check runs at the end, after every tool has finished.' : 'Nothing was confirmed by both the attack and the code.'}
                </p>
                <button className="btn-ghost" onClick={() => setHepuOpen(true)}>Ask Hepu to explain it</button>
              </div>
            </div>
          </section>
          <section className="sheet">
            <div className="sec">
              <div className="sec-h"><h2>False alarms filtered out</h2><span className="muted">raw results → confirmed, per kind of problem</span></div>
              <div className="sec-b"><FpReduction summary={cs} /></div>
            </div>
            <div className="sec">
              <div className="sec-h"><h2>Confirmed links</h2><span className="muted">page that was attacked ↔ line of code behind it</span></div>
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
        <div className="xcheck">
          <p className="xcheck-lead">The cross-check lines up every attack on the running app with the app's own code.
            When <b>both</b> sides point at the same thing, it is a confirmed, real problem. When only one side sees it,
            it is set aside as lower priority — that is how the false alarms get filtered out.</p>

          <section className="panel">
            <div className="panel-h"><h2><Icon name="link" /> Confirmed by both checks</h2>
              <span className="muted">{confirmed} real {confirmed === 1 ? 'problem' : 'problems'} — an attack matched to the exact line of code</span></div>
            <div className="panel-b">
              {corrOf('confirmed').length > 0 ? (
                <>
                  <CorrelationGraph correlations={scan.correlations || []} />
                  <ul className="xconf">
                    {corrOf('confirmed').map((c) => (
                      <li key={c.id} className="xconf-item">
                        <div className="xconf-h"><Icon name="flag" /><b>{cap(plainKind(c.type))}</b> <span className="tech-name">({c.type})</span></div>
                        <div className="where">
                          <div className="where-side where-live"><span className="where-k">Seen while attacking</span>
                            {c.endpoint ? <code>{c.endpoint}</code> : <span className="muted">no page recorded</span>}</div>
                          <span className="where-link" aria-label="matches"><Icon name="link" /></span>
                          <div className="where-side where-code"><span className="where-k">Found in the code</span>
                            {c.file_path ? <code>{c.file_path}{c.line_no ? ':' + c.line_no : ''}</code> : <span className="muted">no file recorded</span>}</div>
                        </div>
                        <details className="xconf-tech">
                          <summary>Why it's confirmed · the {c.finding_ids.length} findings behind it</summary>
                          <p className="rationale">{c.rationale}</p>
                          <ul className="grouped">
                            {c.finding_ids.map((fid) => byId[fid]).filter(Boolean).map((f) => (
                              <li key={f.id} className={'clickable' + (seen.has(f.id) ? ' seen' : '')} onClick={() => openFinding(f)}>
                                <span className={'src src-' + f.source}>{f.source === 'whitebox' ? 'code' : 'attack'}</span>
                                <span className="gtool">{f.tool}</span> <span className="gloc">{breakable(locator(f))}</span></li>
                            ))}
                          </ul>
                        </details>
                      </li>
                    ))}
                  </ul>
                </>
              ) : <p className="found-none">Nothing was confirmed by both checks in this scan.</p>}
            </div>
          </section>

          <div className="xcheck-aside">
            <SideBucket title="Seen while attacking only" sub="the attack flagged these, but the code check didn't back them up"
              items={corrOf('blackbox_only')} byId={byId} onOpen={openFinding} seen={seen} />
            <SideBucket title="In the code only" sub="the code looks risky here, but the attack never reached it (often a false alarm)"
              items={corrOf('whitebox_only')} byId={byId} onOpen={openFinding} seen={seen} />
          </div>
        </div>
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

// One of the two "only one side saw it" groups on the Cross-check tab. Compact by default:
// a plain one-line summary of the top kinds, with the full per-item list behind "Show all".
function SideBucket({ title, sub, items, byId, onOpen, seen }) {
  const counts = {}
  items.forEach((c) => { counts[c.type] = (counts[c.type] || 0) + 1 })
  const top = Object.entries(counts).sort((x, y) => y[1] - x[1])
  const lead = top.slice(0, 3).map(([t, n]) => `${n} ${plainKind(t, n)}`)
  const rest = top.length > 3 ? top.slice(3).reduce((s, [, n]) => s + n, 0) : 0
  return (
    <section className="panel xbucket">
      <div className="panel-h"><h3>{title}</h3><span className="count">{items.length}</span></div>
      <div className="panel-b">
        <p className="muted small">{cap(sub)}.</p>
        {items.length === 0 ? <p className="muted small">None in this check.</p> : (
          <>
            <p className="xbucket-top">Mostly {lead.join(', ')}{rest ? `, and ${rest} more` : ''}.</p>
            <details className="xbucket-more">
              <summary>Show all {items.length}</summary>
              <ul className="xbucket-list">
                {items.map((c) => (
                  <li key={c.id} className="xcorr">
                    <div className="xcorr-h"><b>{cap(plainKind(c.type))}</b> <span className="tech-name">({c.type})</span></div>
                    <div className="loc">{c.endpoint || (c.file_path ? c.file_path + (c.line_no ? ':' + c.line_no : '') : '—')}</div>
                    <ul className="grouped">
                      {c.finding_ids.map((fid) => byId[fid]).filter(Boolean).map((f) => (
                        <li key={f.id} className={'clickable' + (seen.has(f.id) ? ' seen' : '')} onClick={() => onOpen(f)}>
                          <span className={'src src-' + f.source}>{f.source === 'whitebox' ? 'code' : 'attack'}</span>
                          <span className="gtool">{f.tool}</span> <span className="gloc">{breakable(locator(f))}</span></li>
                      ))}
                    </ul>
                  </li>
                ))}
              </ul>
            </details>
          </>
        )}
      </div>
    </section>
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
