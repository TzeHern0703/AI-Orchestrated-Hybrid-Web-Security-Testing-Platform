// "Watch it work": a scan replayed as a sequence of beats, built ONLY from the scan's real
// data (decision log or tool runs, findings, correlations). Pure, no I/O. Nothing here is
// invented: no score, no rank. A fixed-pipeline step has no AI reasoning, so its "why" is a
// plain description of what that step does, labelled as the standard checklist.
import { stepName } from './targets.js'
import { IMPACT_FIX } from './report.js'

export const PHASES = [
  { key: 'look', name: 'Look around', tools: ['nmap', 'gobuster'] },
  { key: 'hunt', name: 'Hunt for weak spots', tools: ['nuclei', 'zap'] },
  { key: 'login', name: 'Try passwords', tools: ['hydra'] },
  { key: 'code', name: 'Read the code', tools: ['semgrep', 'bandit'] },
  { key: 'prove', name: 'Prove it', tools: ['sqlmap'] },
  { key: 'cross', name: 'Cross-check', tools: ['correlation'] },
]
export const phaseOf = (tool) => (PHASES.find((p) => p.tools.includes(tool)) || PHASES[1]).key

// What each step does, in plain words (used when there is no AI reasoning to show).
const WHY = {
  nmap: 'First, look for open doors: which services the app exposes to the network.',
  gobuster: 'Next, look for pages and files that are not linked anywhere but still reachable.',
  nuclei: 'Check the app against a long list of known weaknesses.',
  zap: 'Attack the website itself: send tricky input to every form and page, and watch how it reacts.',
  hydra: 'Try a short list of common passwords on the login.',
  semgrep: "Read the app's code, looking for lines that handle input unsafely.",
  bandit: "Read the app's Python code for unsafe patterns.",
  sqlmap: 'Take each suspected database problem and try to prove it with a real, harmless attack.',
  correlation: 'Compare both sides: does the attack on the running app match a faulty line in the code?',
}

// Plain nouns for the kinds of result a step can return, as [one, many]. Most reuse the
// report's plain names; the ones whose plain name is a phrase get a countable noun here.
const KIND = {
  open_port: ['open door', 'open doors'], content_discovery: ['hidden page', 'hidden pages'],
  technology: ['technology detail', 'technology details'], unclassified: ['unclassified alert', 'unclassified alerts'],
  info_disclosure: ['leaky detail', 'leaky details'], csrf: ['forged request', 'forged requests'],
  cors_misconfig: ['over-open sharing setting', 'over-open sharing settings'],
  command_injection: ['server-command hole', 'server-command holes'], rce: ['code-running hole', 'code-running holes'],
  auth_bypass: ['way in without logging in', 'ways in without logging in'],
  directory_listing: ['exposed folder', 'exposed folders'], path_traversal: ['hidden-file leak', 'hidden-file leaks'],
  file_inclusion: ['file-loading hole', 'file-loading holes'], ssrf: ['server-fetch trick', 'server-fetch tricks'],
  crlf_injection: ['tampered-response hole', 'tampered-response holes'], exposed_panel: ['exposed admin page', 'exposed admin pages'],
}
export function plainKind(type, n = 1) {
  if (KIND[type]) return KIND[type][n === 1 ? 0 : 1]
  const one = IMPACT_FIX[type]?.plain?.toLowerCase() || type.replace(/_/g, ' ')
  return n === 1 ? one : one + 's'
}

function kindsOf(findings) {
  const c = {}
  findings.forEach((f) => { c[f.type] = (c[f.type] || 0) + 1 })
  return Object.entries(c).sort((a, b) => b[1] - a[1]).map(([type, n]) => ({ type, n, label: plainKind(type, n) }))
}

export function buildBeats(scan) {
  if (!scan) return []
  const findings = scan.findings || []
  const byTool = {}
  findings.forEach((f) => { (byTool[f.tool] = byTool[f.tool] || []).push(f) })
  const runOf = (tool) => (scan.tool_runs || []).find((r) => r.tool === tool)

  const aiLog = scan.mode === 'ai' ? (scan.decision_log || []).filter((d) => d.tool) : []
  const order = aiLog.length
    ? aiLog.map((d) => ({ tool: d.tool, source: d.source, why: d.narration || d.reason, said: d.result_summary }))
    : (scan.tool_runs || []).filter((r) => r.tool !== 'correlation').map((r) => ({ tool: r.tool, source: 'pipeline' }))

  let collected = 0
  const beats = order.map((o) => {
    const run = runOf(o.tool)
    const fs = byTool[o.tool] || []
    collected += fs.length
    const failed = run?.status === 'failed'
    return {
      kind: 'step', tool: o.tool, name: stepName(o.tool), phase: phaseOf(o.tool), source: o.source,
      why: (o.why || '').trim() || WHY[o.tool] || `Run ${o.tool}.`,
      outcome: failed ? 'blocked' : fs.length ? 'found' : 'nothing',
      said: o.said || '', found: fs.length, kinds: kindsOf(fs), collected,
      seconds: run?.started_at && run?.finished_at ? Math.round((new Date(run.finished_at) - new Date(run.started_at)) / 1000) : null,
    }
  })

  const running = scan.status === 'queued' || scan.status === 'running'
  const corr = scan.correlations || []
  if (!running && (corr.length || runOf('correlation'))) {
    const confirmed = corr.filter((c) => c.status === 'confirmed').length
    beats.push({
      kind: 'cross', tool: 'correlation', name: stepName('correlation'), phase: 'cross', source: 'engine',
      why: WHY.correlation, outcome: confirmed ? 'found' : 'nothing',
      found: confirmed, issues: corr.length, collected, kinds: [],
    })
  }
  return beats
}

// A step's result in plain words, rebuilt from its real finding counts (so the vocabulary
// matches the rest of the page, whatever wording the backend logged).
export function plainSummary(tool, findings, status) {
  if (status === 'failed') return "This step didn't finish."
  const fs = findings.filter((f) => f.tool === tool)
  if (!fs.length) return 'Nothing found here.'
  const ks = kindsOf(fs)
  const list = ks.slice(0, 4).map((k) => `${k.n} ${k.label}`)
  const rest = ks.length > 4 ? ` and ${ks.length - 4} other ${ks.length - 4 === 1 ? 'kind' : 'kinds'}` : ''
  const verb = tool === 'sqlmap' ? 'Proved' : 'Found'
  return `${verb} ${fs.length}: ${list.join(', ')}${rest}.`
}

// The first one or two sentences of a step's reasoning (full text stays available).
export function brief(text) {
  const t = String(text || '').trim()
  const parts = t.match(/[^.!?]+[.!?]+(\s+|$)/g) || [t]
  let out = parts.slice(0, 2).join('').trim()
  if (out.length > 240) out = out.slice(0, 237).replace(/\s+\S*$/, '') + '…'
  return { short: out || t, more: out.length < t.length }
}

// The phases that ran, in the order they FIRST happened (an AI run picks its own order).
export function phasesUsed(beats) {
  const seen = []
  beats.forEach((b) => { if (!seen.includes(b.phase)) seen.push(b.phase) })
  return seen.map((k) => PHASES.find((p) => p.key === k))
}
