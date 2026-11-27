import React, { useState, useRef, useEffect } from 'react'

const SEV_COLORS = {
  critical: 'var(--sev-critical)', high: 'var(--sev-high)', medium: 'var(--sev-medium)',
  low: 'var(--sev-low)', info: 'var(--sev-info)',
}
const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info']

// --- pipeline flow: the tools as a left-to-right run, status + timing ----------------
export function PipelineFlow({ toolRuns }) {
  if (!toolRuns?.length) return null
  const took = (r) => (r.started_at && r.finished_at)
    ? Math.round((new Date(r.finished_at) - new Date(r.started_at)) / 1000) + 's' : ''
  return (
    <div className="flow">
      {toolRuns.map((r, i) => (
        <React.Fragment key={i}>
          {i > 0 && <span className="flow-arrow">→</span>}
          <div className={'flow-node flow-' + r.status} title={(r.commands || []).join('\n')}>
            <div className="flow-tool">{r.tool}</div>
            <div className="flow-meta">{r.findings}f {took(r)}</div>
          </div>
        </React.Fragment>
      ))}
    </div>
  )
}

// --- severity donut (SVG) ------------------------------------------------------------
export function SeverityDonut({ findings }) {
  const counts = {}
  findings.forEach((f) => { counts[f.severity] = (counts[f.severity] || 0) + 1 })
  const total = findings.length || 1
  const segs = SEV_ORDER.filter((s) => counts[s]).map((s) => ({ s, n: counts[s] }))
  let acc = 0
  const R = 52, C = 2 * Math.PI * R
  return (
    <div className="chart">
      <svg viewBox="0 0 140 140" width="140" height="140">
        <circle cx="70" cy="70" r={R} fill="none" style={{ stroke: 'var(--track)' }} strokeWidth="16" />
        {segs.map(({ s, n }) => {
          const frac = n / total, dash = frac * C
          const el = <circle key={s} cx="70" cy="70" r={R} fill="none" style={{ stroke: SEV_COLORS[s] }}
            strokeWidth="16" strokeDasharray={`${dash} ${C - dash}`} strokeDashoffset={-acc * C}
            transform="rotate(-90 70 70)" />
          acc += frac
          return el
        })}
        <text x="70" y="66" textAnchor="middle" className="donut-num">{findings.length}</text>
        <text x="70" y="84" textAnchor="middle" className="donut-lbl">findings</text>
      </svg>
      <div className="legend">
        {segs.map(({ s, n }) => (
          <span key={s}><i style={{ background: SEV_COLORS[s] }} />{s} {n}</span>
        ))}
      </div>
    </div>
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
    <svg className="corr-graph" viewBox={`0 0 600 ${H}`} width="100%" height={H}>
      <text x="120" y="18" textAnchor="middle" className="g-head">runtime (black-box)</text>
      <text x="480" y="18" textAnchor="middle" className="g-head">source (white-box)</text>
      {confirmed.map((c, i) => (
        <g key={c.id}>
          <line x1="230" y1={y(i)} x2="370" y2={y(i)} style={{ stroke: 'var(--ok)' }} strokeWidth="2" />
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
        <a className="btn-dl" href={pcapHref} download>⬇ Download .pcap <span className="muted">(open in Wireshark)</span></a>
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
      <div className="wire-list">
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
                {e.atk != null && <span className="xchg-atk" title="payload sent">⚡ {e.atk.slice(0, 40)}</span>}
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
        n: d.step ?? i + 1, source: d.source, action: d.action, reason: d.reason,
        tool, outcome: d.outcome, commands: cmdsFor(tool),
        ok: !/fail|error/i.test(d.outcome || ''),
      }
    })
  } else {
    steps = (scan.tool_runs || []).map((r, i) => ({
      n: i + 1, source: 'pipeline', action: 'run_' + r.tool, reason: null,
      tool: r.tool, outcome: `${r.status} · ${r.findings} findings`, commands: r.commands || [],
      ok: r.status !== 'failed',
    }))
  }

  // auto-scroll to the newest line as the scan streams in
  useEffect(() => { if (ref.current) ref.current.scrollTop = ref.current.scrollHeight }, [steps.length, scan.status])

  const model = aiMode ? 'qwen2.5:7b' : 'fixed-pipeline'
  return (
    <div className="term" ref={ref}>
      <div className="term-head">
        <span className="term-dot r" /><span className="term-dot y" /><span className="term-dot g" />
        <span className="term-title">ai-commander · {model} · target: {scan.target}</span>
      </div>
      <div className="term-body">
        <div className="t-line t-sys">$ orchestrate --target {scan.target} --mode {scan.mode}</div>
        {steps.map((s, i) => (
          <div className="t-step" key={i}>
            <div className="t-line t-step-h">
              <span className="t-prompt">●</span> step {s.n}
              <span className={'t-src t-src-' + s.source}>{s.source}</span>
            </div>
            {s.reason && <div className="t-line t-think"><span className="t-c">~</span> {s.reason}</div>}
            <div className="t-line t-act"><span className="t-c">›</span> {s.action}</div>
            {s.commands.map((c, j) => <div className="t-line t-cmd" key={j}><span className="t-c">$</span> {c}</div>)}
            <div className={'t-line t-out ' + (s.ok ? 't-ok' : 't-bad')}>
              <span className="t-c">{s.ok ? '✓' : '✗'}</span> {s.outcome}</div>
            {(() => {
              const res = resultFor(s.tool)
              return (<>
                {onWire(s.tool) > 0 && <div className="t-line t-wire"><span className="t-c">≋</span> {onWire(s.tool).toLocaleString()} HTTP requests captured on the wire</div>}
                {res.breakdown && <div className="t-line t-res"><span className="t-c">↳</span> {res.breakdown}</div>}
                {res.notable.map((f, k) => (
                  <div className="t-line t-hit" key={k}><span className="t-c">·</span>
                    <span className={'t-sev t-sev-' + f.severity}>{f.severity}</span>{' '}
                    <span className="t-hit-type">{f.type}</span> {_loc(f)}</div>
                ))}
              </>)
            })()}
          </div>
        ))}
        {running
          ? <div className="t-line t-sys">{steps.length ? '' : 'booting commander… '}<span className="t-cursor">▌</span></div>
          : <div className="t-line t-sys t-done">— session {scan.status} · {steps.length} steps —</div>}
      </div>
    </div>
  )
}

// --- finding evidence drawer --------------------------------------------------------
export function FindingDrawer({ finding, onClose }) {
  if (!finding) return null
  return (
    <div className="drawer-bg" onClick={onClose}>
      <aside className="drawer" onClick={(e) => e.stopPropagation()}>
        <button className="drawer-x" onClick={onClose}>×</button>
        <h3>{finding.tool} · {finding.type}</h3>
        <div className="kv"><span>severity</span><b className={'sev sev-' + finding.severity}>{finding.severity}</b></div>
        <div className="kv"><span>confidence</span><b>{finding.confidence}</b></div>
        <div className="kv"><span>locator</span><b className="small">{finding.endpoint || finding.file_path || finding.service}
          {finding.http_param ? ' (' + finding.http_param + ')' : ''}{finding.line_no ? ':' + finding.line_no : ''}</b></div>
        <h4>Evidence</h4>
        <pre className="evidence">{finding.evidence || '—'}</pre>
        <h4>Raw tool output</h4>
        <pre className="raw">{JSON.stringify(finding.raw, null, 2)}</pre>
      </aside>
    </div>
  )
}

export function useDrawer() {
  const [finding, setFinding] = useState(null)
  return { finding, open: setFinding, close: () => setFinding(null) }
}
