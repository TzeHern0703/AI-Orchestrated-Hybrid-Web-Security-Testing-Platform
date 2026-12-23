import React, { useState, useRef, useEffect } from 'react'
import Icon from './Icon.jsx'
import { stepName, targetInfo } from '../targets.js'
import { brief, plainSummary } from '../watch.js'

const SEV_COLORS = {
  critical: 'var(--sev-critical)', high: 'var(--sev-high)', medium: 'var(--sev-medium)',
  low: 'var(--sev-low)', info: 'var(--sev-info)',
}
const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info']

// --- collection log: the tools as an ordered run, status + timing --------------------
export function PipelineFlow({ toolRuns, running }) {
  if (!toolRuns?.length) return null
  const took = (r) => (r.started_at && r.finished_at)
    ? Math.round((new Date(r.finished_at) - new Date(r.started_at)) / 1000) + 's' : ''
  const icon = (r) => (r.status === 'failed' ? 'cross' : r.finished_at || r.status === 'done' ? 'check' : 'clock')
  return (
    <section className="flow-wrap" aria-label="What we did, in order">
      <h2 className="flow-title">What we did</h2>
      <div className="flow-scroll"><ol className="flow">
        {toolRuns.map((r, i) => (
          <li key={i} className={'flow-node flow-' + (r.status === 'failed' ? 'failed' : (r.finished_at || r.status === 'done') ? 'done' : 'running')}
            title={(r.commands || []).join('\n')}>
            <div className="flow-tool"><Icon name={icon(r)} label={r.status} />{stepName(r.tool)}</div>
            <div className="flow-meta"><span className="flow-t">{r.tool}</span><br /><span className="nw">{r.findings} found{took(r) ? ' · ' + took(r) : ''}</span></div>
          </li>
        ))}
        {running && <li className="flow-node flow-running">
          <div className="flow-tool"><Icon name="clock" label="waiting" />Next step</div><div className="flow-meta">waiting</div></li>}
      </ol></div>
    </section>
  )
}

// --- severity distribution: ruled rows, one per level ---------------------------------
export function SeverityTable({ findings }) {
  const counts = {}
  findings.forEach((f) => { counts[f.severity] = (counts[f.severity] || 0) + 1 })
  const max = Math.max(1, ...Object.values(counts))
  return (
    <>
      <p className="dist-total"><b>{findings.length}</b>findings</p>
      <div className="bars">
        {SEV_ORDER.filter((s) => counts[s]).map((s) => (
          <div key={s} className="bar-row sev-row">
            <span className="bar-lbl"><i className="sev-key" style={{ background: SEV_COLORS[s] }} />{s}</span>
            <span className="bar-track"><span className="bar-fill" style={{ width: (counts[s] / max * 100) + '%', background: SEV_COLORS[s] }} /></span>
            <span className="bar-n">{counts[s]}</span>
          </div>
        ))}
      </div>
    </>
  )
}

// --- result report: one row per correlation, evidence from each side, FLAG -------------
const STATUS_RANK = { confirmed: 0, blackbox_only: 1, whitebox_only: 2 }
const FLAG_LABEL = { confirmed: 'Both checks agree', blackbox_only: 'Seen while attacking', whitebox_only: 'In the code only' }

function Evidence({ findings, onOpen, seen }) {
  if (!findings.length) return <span className="ev-none">none</span>
  const byTool = {}
  findings.forEach((f) => { (byTool[f.tool] = byTool[f.tool] || []).push(f) })
  return (
    <span className="ev">
      {Object.entries(byTool).map(([tool, fs]) => (
        <button key={tool} type="button" className={'ev-btn' + (fs.every((f) => seen.has(f.id)) ? ' seen' : '')}
          onClick={() => onOpen(fs[0])} title={`Open ${tool}'s evidence`}>
          {tool}{fs.length > 1 ? ' ×' + fs.length : ''}
        </button>
      ))}
    </span>
  )
}

export function ResultReport({ correlations, byId, onOpen, seen, running }) {
  const [all, setAll] = useState(false)
  const rows = [...correlations].sort((a, b) =>
    (STATUS_RANK[a.status] ?? 9) - (STATUS_RANK[b.status] ?? 9) || b.confidence - a.confidence)
  if (!rows.length) {
    return <p className="empty">{running
      ? <><b>No results yet.</b>Correlation runs after every tool has finished.</>
      : <><b>No correlations.</b>The tools found nothing that maps to a vulnerability class.</>}</p>
  }
  const shown = all ? rows : rows.slice(0, 10)
  return (
    <>
      <div className="table-wrap">
        <table className="result">
          <thead><tr>
            <th>Kind of problem</th><th>Seen while attacking</th><th>Found in the code</th><th>Page ↔ line of code</th>
            <th>How sure</th><th className="num">Conf.</th>
          </tr></thead>
          <tbody>
            {shown.map((c) => {
              const fs = c.finding_ids.map((fid) => byId[fid]).filter(Boolean)
              return (
                <tr key={c.id} className={'row-' + c.status}>
                  <td className="cls">{c.type.split("_").map((p, i) => <React.Fragment key={i}>{i > 0 && <>_<wbr /></>}{p}</React.Fragment>)}</td>
                  <td><Evidence findings={fs.filter((f) => f.source === 'blackbox')} onOpen={onOpen} seen={seen} /></td>
                  <td><Evidence findings={fs.filter((f) => f.source === 'whitebox')} onOpen={onOpen} seen={seen} /></td>
                  <td className="locs">
                    <div>{c.endpoint || <span className="to">no endpoint served</span>}</div>
                    <div><span className="to">↔ </span>{c.file_path ? c.file_path + (c.line_no ? ':' + c.line_no : '') : <span className="to">no source match</span>}</div>
                  </td>
                  <td><span className={'flag flag-' + c.status}>{c.status === 'confirmed' && <Icon name="link" />}{FLAG_LABEL[c.status] || c.status}</span></td>
                  <td className="num conf-n">{Number(c.confidence).toFixed(2)}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
      {rows.length > 10 && (
        <div className="more-row"><button className="btn-ghost small" onClick={() => setAll((v) => !v)}>
          {all ? 'Show the first 10' : `Show all ${rows.length} results`}</button></div>
      )}
      <p className="ref-range"><b>How the confidence scores work</b> (fixed rules, explained per result on the Cross-check tab):
        both checks agree 0.85–0.95 · seen while attacking 0.40–0.70 · in the code only 0.30.</p>
    </>
  )
}

// --- findings-by-type bars -----------------------------------------------------------
export function TypeBars({ findings }) {
  const counts = {}
  findings.forEach((f) => { counts[f.type] = (counts[f.type] || 0) + 1 })
  const rows = Object.entries(counts).sort((a, b) => b[1] - a[1])
  const max = Math.max(1, ...rows.map((r) => r[1]))
  return (
    <div className="bars">
      {rows.map(([t, n]) => (
        <div key={t} className="bar-row">
          <span className="bar-lbl">{t}</span>
          <span className="bar-track"><span className="bar-fill" style={{ width: (n / max * 100) + '%' }} /></span>
          <span className="bar-n">{n}</span>
        </div>
      ))}
    </div>
  )
}

// --- FP-reduction gauge: raw sqli -> confirmed --------------------------------------
export function FpReduction({ summary }) {
  const byType = summary?.by_type || {}
  const rows = Object.entries(byType).map(([t, b]) => {
    const raw = (b.confirmed || 0) + (b.blackbox_only || 0) + (b.whitebox_only || 0)
    return { t, raw, confirmed: b.confirmed || 0 }
  }).filter((r) => r.raw > 0)
  if (!rows.length) return null
  return (
    <div className="fp">
      {rows.map((r) => {
        const rest = r.raw - r.confirmed
        return (
          <div key={r.t} className="fp-row">
            <b title={r.t}>{r.t}</b>
            <span className="fp-bar">
              {r.confirmed > 0 && <span className="fp-confirmed" style={{ flex: r.confirmed }}>{r.confirmed} confirmed</span>}
              {rest > 0 && <span className="fp-rest" style={{ flex: rest }}>{rest} unconfirmed</span>}
            </span>
            <span className="muted small">{r.raw} raw → {r.confirmed} confirmed</span>
          </div>
        )
      })}
    </div>
  )
}

// --- correlation graph: black-box endpoints <-> white-box source (confirmed) --------
export function CorrelationGraph({ correlations }) {
  const confirmed = correlations.filter((c) => c.status === 'confirmed' && c.endpoint && c.file_path)
  if (!confirmed.length) return <p className="muted small">No confirmed cross-world links yet.</p>
  const H = Math.max(80, confirmed.length * 64 + 20)
  const y = (i) => 40 + i * 64
  return (
    <>
    <ul className="corr-list">
      {confirmed.map((c) => (
        <li key={c.id}>
          <span className="flag flag-confirmed"><Icon name="link" />{c.type}</span>
          <span className="g-box g-bb">{c.endpoint}</span>
          <span className="g-box g-wb">{c.file_path}:{c.line_no}</span>
        </li>
      ))}
    </ul>
    <svg className="corr-graph" viewBox={`0 0 600 ${H}`} width="100%" height={H}>
      <text x="120" y="18" textAnchor="middle" className="g-head">seen while attacking</text>
      <text x="480" y="18" textAnchor="middle" className="g-head">found in the code</text>
      {confirmed.map((c, i) => (
        <g key={c.id}>
          <line x1="230" y1={y(i)} x2="370" y2={y(i)} style={{ stroke: 'var(--btn)' }} strokeWidth="2" />
          <circle cx="230" cy={y(i)} r="4" style={{ fill: 'var(--bb)' }} />
          <circle cx="370" cy={y(i)} r="4" style={{ fill: 'var(--wb)' }} />
          <text x="300" y={y(i) - 8} textAnchor="middle" className="g-type">{c.type}</text>
          <foreignObject x="4" y={y(i) - 16} width="226" height="34">
            <div className="g-box g-bb">{c.endpoint}</div>
          </foreignObject>
          <foreignObject x="374" y={y(i) - 16} width="222" height="34">
            <div className="g-box g-wb">{c.file_path}:{c.line_no}</div>
          </foreignObject>
        </g>
      ))}
    </svg>
    </>
  )
}

// --- methodology: the exact commands each tool ran ----------------------------------
export function Methodology({ toolRuns }) {
  const withCmds = (toolRuns || []).filter((r) => (r.commands || []).length)
  if (!withCmds.length) return <p className="muted small">No recorded commands.</p>
  return (
    <div className="method">
      {withCmds.map((r, i) => (
        <div key={i} className="method-tool">
          <div className="method-name">{r.tool}</div>
          {r.commands.map((cmd, j) => <pre key={j} className="cmd">{cmd}</pre>)}
        </div>
      ))}
    </div>
  )
}

// --- On the wire: REAL captured traffic (sniffer sidecar -> /scans/{id}/wire) -------
function _clock(ts) {
  const d = new Date(ts * 1000)
  return d.toLocaleTimeString([], { hour12: false }) + '.' + String(d.getMilliseconds()).padStart(3, '0')
}
function _mb(n) { return n >= 1e6 ? (n / 1e6).toFixed(1) + ' MB' : (n / 1e3).toFixed(1) + ' KB' }

export function WireView({ wire, pcapHref }) {
  const [onlyPayload, setOnlyPayload] = useState(true)
  if (!wire) return <p className="muted small">Loading capture…</p>
  if (wire.error) return <p className="muted small">No packet capture for this scan ({wire.error}).</p>
  const reqs = (onlyPayload ? wire.payload_requests : wire.recent_requests) || []
  const byTool = Object.entries(wire.requests_by_tool || {}).sort((a, b) => b[1] - a[1])
  const max = Math.max(1, ...byTool.map((t) => t[1]))
  const cls = wire.responses_by_class || {}
  return (
    <div className="wire">
      <div className="wire-stats">
        <span className="chip"><b>{wire.packets.toLocaleString()}</b> packets</span>
        <span className="chip"><b>{_mb(wire.bytes)}</b> on the wire</span>
        <span className="chip"><b>{wire.http_requests.toLocaleString()}</b> HTTP requests</span>
        {['2xx', '3xx', '4xx', '5xx'].filter((k) => cls[k]).map((k) => (
          <span key={k} className={'chip chip-' + k}><b>{cls[k].toLocaleString()}</b> {k}</span>
        ))}
        <a className="btn btn-dl" href={pcapHref} download><Icon name="download" />Download .pcap <span className="muted">(open in Wireshark)</span></a>
      </div>
      {byTool.length > 0 && (
        <div className="bars wire-bars">
          {byTool.map(([t, n]) => (
            <div key={t} className="bar-row">
              <span className="bar-lbl">{t}</span>
              <span className="bar-track"><span className="bar-fill" style={{ width: (n / max * 100) + '%' }} /></span>
              <span className="bar-n wire-n">{n.toLocaleString()}</span>
            </div>
          ))}
        </div>
      )}
      <label className="xchg-toggle small">
        <input type="checkbox" checked={onlyPayload} onChange={(e) => setOnlyPayload(e.target.checked)} />
        payload-carrying requests only (latest {reqs.length})
      </label>
      <div className="log">
        {reqs.length === 0 && <p className="muted small">none captured yet</p>}
        {reqs.slice().reverse().map((r, i) => (
          <div className={'wire-row' + (r.payload ? ' wire-hot' : '')} key={i}>
            <span className="wire-ts">{_clock(r.ts)}</span>
            <span className="wire-tool">{r.tool}</span>
            <span className="wire-req">{r.request}</span>
            {r.body && <div className="wire-body">{r.body}</div>}
          </div>
        ))}
      </div>
    </div>
  )
}

// --- Traffic: HTTP exchanges reconstructed from tool evidence -----------------------
// Phase 2 adds the real packet capture (.pcap); this is the app-layer view derived from
// what the tools already recorded (ZAP attack/param/inputVector/evidence, etc.).
function _statusOf(ev) {
  const m = /HTTP\/\d(?:\.\d)?\s+(\d{3})/.exec(ev || '')
  return m ? parseInt(m[1], 10) : null
}
function _exchange(f, host) {
  const [method = 'GET', rawPath = '/'] = (f.endpoint || '').split(' ')
  const r = f.raw || {}
  const atk = r.attack != null ? String(r.attack) : (r.payload != null ? String(r.payload) : null)
  const param = f.http_param || r.param || null
  const vec = (r.inputVector || '').toLowerCase()
  const req = [`${method} ${rawPath} HTTP/1.1`, `Host: ${host}`]
  let body = null
  if (atk != null && param) {
    if (vec.includes('json')) { req.push('Content-Type: application/json'); body = `{ "${param}": ${JSON.stringify(atk)} }` }
    else if (vec.includes('form')) { req.push('Content-Type: application/x-www-form-urlencoded'); body = `${param}=${encodeURIComponent(atk)}` }
    else if (vec.includes('header')) req.push(`${param}: ${atk}`)
    else if (vec.includes('cookie')) req.push(`Cookie: ${param}=${atk}`)
    else { req[0] = `${method} ${rawPath}${rawPath.includes('?') ? '&' : '?'}${param}=${encodeURIComponent(atk)} HTTP/1.1` }
  }
  const status = _statusOf(f.raw?.evidence || f.evidence)
  return { req, body, status, note: (f.raw?.evidence || f.evidence || '').slice(0, 200), atk }
}

export function TrafficView({ scan }) {
  const [onlyAttacks, setOnlyAttacks] = useState(false)
  const host = scan.target
  let rows = (scan.findings || []).filter((f) => f.endpoint)
  const x = (f) => _exchange(f, host)
  if (onlyAttacks) rows = rows.filter((f) => x(f).atk != null)
  // attacks first, then by endpoint
  rows = [...rows].sort((a, b) => (x(b).atk ? 1 : 0) - (x(a).atk ? 1 : 0))
  if (!rows.length) return <p className="muted small">No HTTP traffic to show.</p>
  return (
    <div>
      <label className="xchg-toggle small">
        <input type="checkbox" checked={onlyAttacks} onChange={(e) => setOnlyAttacks(e.target.checked)} />
        attacks only (requests carrying a payload)
      </label>
      <div className="xchg-list">
        {rows.slice(0, 60).map((f, i) => {
          const e = x(f)
          const sev = e.status && e.status >= 500 ? 'bad' : (e.atk ? 'warn' : 'ok')
          return (
            <div className="xchg" key={i}>
              <div className="xchg-meta">
                <span className={'src src-' + f.source}>{f.tool}</span>
                <span className="xchg-type">{f.type}</span>
                {e.atk != null && <span className="xchg-atk" title="payload sent"><Icon name="bolt" />{e.atk.slice(0, 40)}</span>}
              </div>
              <pre className="xchg-req">{e.req.join('\n')}{e.body ? '\n\n' + e.body : ''}</pre>
              <div className={'xchg-res xchg-' + sev}>
                ← {e.status ? 'HTTP ' + e.status : 'response'}{e.note ? '  ·  ' + e.note : ''}</div>
            </div>
          )
        })}
      </div>
      {rows.length > 60 && <p className="muted small">showing 60 of {rows.length} exchanges</p>}
    </div>
  )
}

// --- AI terminal: a live console of the commander thinking + acting -----------------
const _RUNNING = new Set(['queued', 'running'])


function _loc(f) {
  if (f.endpoint) return f.endpoint + (f.http_param ? ' (' + f.http_param + ')' : '')
  if (f.file_path) return f.file_path + (f.line_no ? ':' + f.line_no : '')
  return f.service || ''
}

export function AiTerminal({ scan, wire }) {
  const onWire = (tool) => (wire && wire.requests_by_tool && wire.requests_by_tool[tool]) || 0
  const ref = useRef(null)
  const running = _RUNNING.has(scan.status)
  const cmdsFor = (tool) => {
    const r = (scan.tool_runs || []).find((x) => x.tool === tool)
    return r ? (r.commands || []) : []
  }

  // findings grouped by the tool that produced them, for per-step results
  const byTool = {}
  ;(scan.findings || []).forEach((f) => { (byTool[f.tool] = byTool[f.tool] || []).push(f) })
  const cs = scan.correlation_summary && scan.correlation_summary.by_status
  const resultFor = (tool) => {
    if (tool === 'correlation' && cs) {
      return {
        breakdown: Object.entries(cs).map(([k, n]) => `${k.replace('_', '-')}×${n}`).join('  '),
        notable: [],
      }
    }
    const fs = byTool[tool] || []
    const tc = {}
    fs.forEach((f) => { tc[f.type] = (tc[f.type] || 0) + 1 })
    const breakdown = Object.entries(tc).sort((a, b) => b[1] - a[1]).map(([t, n]) => `${t}×${n}`).join('  ')
    const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
    const notable = fs
      .filter((f) => f.severity === 'high' || f.severity === 'critical' || f.type === 'sqli')
      .sort((a, b) => (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9))
      .slice(0, 6)
    return { breakdown, notable }
  }

  // Prefer the AI decision log (ai mode); fall back to the tool pipeline (fixed mode).
  let steps
  const aiMode = scan.mode === 'ai' && (scan.decision_log || []).length > 0
  if (aiMode) {
    steps = scan.decision_log.map((d, i) => {
      const tool = d.tool || (d.action || '').replace(/^run_/, '')
      return {
        n: d.step ?? i + 1, source: d.source, action: d.action,
        reason: d.narration || d.reason,  // plain-language "why" when present
        say: tool && tool !== 'finish' ? plainSummary(tool, scan.findings || [], (scan.tool_runs || []).find((r) => r.tool === tool)?.status) : '',
        tool, outcome: d.outcome, commands: cmdsFor(tool),
        ok: !/fail|error/i.test(d.outcome || ''),
      }
    })
  } else {
    steps = (scan.tool_runs || []).map((r, i) => ({
      n: i + 1, source: 'pipeline', action: 'run_' + r.tool, reason: null,
      tool: r.tool, outcome: `${r.status} · ${r.findings} findings`, commands: r.commands || [],
      say: r.tool === 'correlation' ? '' : plainSummary(r.tool, scan.findings || [], r.status),
      ok: r.status !== 'failed',
    }))
  }

  // auto-scroll to the newest line as the scan streams in
  // (only while running: a finished check opens at step 1 so it reads top to bottom)
  useEffect(() => { if (running && ref.current) ref.current.scrollTop = ref.current.scrollHeight }, [steps.length, running])

  // the model actually in use, recorded on the decision log at run time (not hard-coded)
  const model = aiMode
    ? ((scan.decision_log || []).find((d) => d.model)?.model || 'AI commander')
    : 'fixed-pipeline'
  const SRC_WORD = { ai: 'AI choice', fallback: 'standard checklist (fallback)', pipeline: 'standard checklist' }
  return (
    <div className="term" ref={ref}>
      <div className="term-head">
        <span className="term-title">Step by step · {aiMode ? 'decided by the AI commander' : 'standard checklist'} · {targetInfo(scan.target).short}</span>
      </div>
      <ol className="term-body">
        {steps.map((s, i) => (
          <li className={'t-step' + (s.ok ? '' : ' t-step-bad')} key={i}>
            <span className="t-dot" aria-hidden><Icon name={s.ok ? 'check' : 'cross'} /></span>
            <div className="t-line t-step-h">
              <span>Step {s.n}{s.tool && s.tool !== s.action ? ': ' + stepName(s.tool) : ''}</span>
              <span className={'t-src t-src-' + s.source}>{SRC_WORD[s.source] || s.source}</span>
            </div>
            {s.reason && (() => {
              const b = brief(s.reason)
              return (<>
                <div className="t-line t-think">{b.short}</div>
                {b.more && <details className="t-more"><summary>Show the AI's full reasoning</summary><div className="t-line">{s.reason}</div></details>}
              </>)
            })()}
            {s.say && <div className="t-line t-res t-say"><span className="t-c"><Icon name="corner" /></span> {s.say}</div>}
            <details className="t-what"><summary>What ran</summary><div className="t-tech">
              <div className="t-line t-act"><span className="t-c"><Icon name="arrow" /></span> {s.action}</div>
              {s.commands.map((c, j) => <div className="t-line t-cmd" key={j}><span className="t-c">$</span> {c}</div>)}
              <div className={'t-line t-out ' + (s.ok ? 't-ok' : 't-bad')}>
                <span className="t-c"><Icon name={s.ok ? 'check' : 'cross'} /></span> {s.outcome}</div>
              {(() => {
                const res = resultFor(s.tool)
                return (<>
                  {onWire(s.tool) > 0 && <div className="t-line t-wire"><span className="t-c"><Icon name="pulse" /></span> {onWire(s.tool).toLocaleString()} HTTP requests captured on the wire</div>}
                  {res.breakdown && <div className="t-line t-res"><span className="t-c"><Icon name="corner" /></span> {res.breakdown}</div>}
                  {res.notable.map((f, k) => (
                    <div className="t-line t-hit" key={k}><span className="t-c"><Icon name="bolt" /></span>
                      <span className={'t-sev t-sev-' + f.severity}>{f.severity}</span>{' '}
                      <span className="t-hit-type">{f.type}</span> {_loc(f)}</div>
                  ))}
                </>)
              })()}
            </div></details>
          </li>
        ))}
        {running
          ? <li className="t-step t-step-now"><span className="t-dot" aria-hidden><Icon name="clock" /></span>
            <div className="t-line t-step-h"><span>{steps.length ? 'Working on the next step…' : 'Starting the check…'}</span></div></li>
          : <li className="t-step t-step-end"><span className="t-dot" aria-hidden><Icon name="flag" /></span>
            <div className="t-line t-step-h"><span>Check {scan.status === 'done' ? 'finished' : scan.status} · {steps.length} steps</span></div>
            {aiMode && <div className="t-model">AI model used: <code>{model}</code></div>}</li>}
      </ol>
    </div>
  )
}

// --- finding evidence drawer --------------------------------------------------------
export function FindingDrawer({ finding, onClose }) {
  useEffect(() => {
    if (!finding) return undefined
    const onKey = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [finding, onClose])
  if (!finding) return null
  return (
    <div className="drawer-bg" onClick={onClose}>
      <aside className="drawer" role="dialog" aria-modal="true" aria-label={`${finding.tool} ${finding.type} evidence`}
        onClick={(e) => e.stopPropagation()}>
        <div className="drawer-head">
          <h3>{finding.tool} · {finding.type}</h3>
          <button className="icon-btn" onClick={onClose} aria-label="Close evidence" autoFocus><Icon name="close" /></button>
        </div>
        <div className="drawer-body">
          <div className="kv"><span>Severity</span><b><span className={'sev sev-' + finding.severity}>{finding.severity}</span></b></div>
          <div className="kv"><span>Side</span><b><span className={'src src-' + finding.source}>{finding.source === 'whitebox' ? 'found in the code (white-box)' : 'seen while attacking (black-box)'}</span></b></div>
          <div className="kv"><span>Confidence</span><b>{finding.confidence}</b></div>
          <div className="kv"><span>Locator</span><b className="mono small">{finding.endpoint || finding.file_path || finding.service}
            {finding.http_param ? ' (' + finding.http_param + ')' : ''}{finding.line_no ? ':' + finding.line_no : ''}</b></div>
          <h4>Evidence</h4>
          <pre className="evidence">{finding.evidence || '—'}</pre>
          <h4>Raw tool output</h4>
          <pre className="raw">{JSON.stringify(finding.raw, null, 2)}</pre>
        </div>
      </aside>
    </div>
  )
}

export function useDrawer() {
  const [finding, setFinding] = useState(null)
  return { finding, open: setFinding, close: () => setFinding(null) }
}
