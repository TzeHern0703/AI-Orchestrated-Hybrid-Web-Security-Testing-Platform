// The security forecast: a plain-language reading of a scan's EXISTING correlations.
// Pure (no I/O) and presentation-only: it never changes what the engine decided. Every
// correlation is placed on a 3x3 impact matrix, the way a weather service rates a warning:
//   how sure  (columns) = the engine's own status: in the code only / seen while attacking /
//                         both checks agree (confirmed)
//   how bad   (rows)    = the worst severity among the correlation's linked findings
// and each cell carries a warning level. The scan's level is the highest level that has
// anything in it.

const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }

export const COLS = [
  { key: 'whitebox_only', label: 'In the code only', hint: 'found by reading the code, never reached while attacking' },
  { key: 'blackbox_only', label: 'Seen while attacking', hint: 'found while attacking, no matching code found' },
  { key: 'confirmed', label: 'Both checks agree', hint: 'seen while attacking AND found in the code' },
]
export const ROWS = [
  { key: 'serious', label: 'Serious', hint: 'critical or high severity' },
  { key: 'moderate', label: 'Moderate', hint: 'medium severity' },
  { key: 'minor', label: 'Minor', hint: 'low or informational' },
]

// Warning level per cell, rows top (serious) to bottom (minor), columns left to right.
const GRID = {
  serious: ['yellow', 'amber', 'red'],
  moderate: ['yellow', 'yellow', 'amber'],
  minor: ['none', 'none', 'yellow'],
}

export const LEVELS = {
  red: { rank: 3, name: 'Red warning', action: 'Act now', blurb: 'A serious problem that both checks agree on.' },
  amber: { rank: 2, name: 'Amber warning', action: 'Check soon', blurb: 'A likely problem worth checking before going live.' },
  yellow: { rank: 1, name: 'Yellow warning', action: 'Keep an eye on it', blurb: 'Possible, but not proven or not serious.' },
  none: { rank: 0, name: 'No warning', action: 'Noted', blurb: 'Minor and unproven.' },
  clear: { rank: 0, name: 'No warnings', action: 'Nothing to act on', blurb: 'Nothing raised a warning in this check.' },
  pending: { rank: -1, name: 'Check in progress', action: 'Wait for the result', blurb: 'The warning is set once every step has run.' },
}

export function rowOf(severity) {
  const r = SEV_RANK[severity] ?? 0
  return r >= 3 ? 'serious' : r === 2 ? 'moderate' : 'minor'
}

export function levelOf(status, severity) {
  const col = COLS.findIndex((c) => c.key === status)
  if (col < 0) return 'none'
  return GRID[rowOf(severity)][col]
}

// The worst severity among a correlation's linked findings.
export function correlationSeverity(c, byId) {
  const rank = (c.finding_ids || []).map((id) => byId[id]).filter(Boolean)
    .reduce((m, f) => Math.max(m, SEV_RANK[f.severity] ?? 0), 0)
  return Object.keys(SEV_RANK).find((k) => SEV_RANK[k] === rank) || 'info'
}

export function forecast(scan) {
  if (!scan) return null
  const byId = Object.fromEntries((scan.findings || []).map((f) => [f.id, f]))
  const cells = {}
  ROWS.forEach((r) => COLS.forEach((c) => {
    cells[r.key + ':' + c.key] = { row: r.key, col: c.key, level: GRID[r.key][COLS.indexOf(c)], items: [] }
  }))
  for (const c of scan.correlations || []) {
    if (!COLS.some((col) => col.key === c.status)) continue
    const severity = correlationSeverity(c, byId)
    cells[rowOf(severity) + ':' + c.status].items.push({ ...c, severity })
  }
  const running = scan.status === 'queued' || scan.status === 'running'
  const top = Object.values(cells).filter((x) => x.items.length)
    .reduce((best, x) => (LEVELS[x.level].rank > LEVELS[best].rank ? x.level : best), 'clear')
  const level = running ? 'pending' : (top === 'none' ? 'clear' : top)
  const count = (lvl) => Object.values(cells).filter((x) => x.level === lvl).reduce((n, x) => n + x.items.length, 0)
  return {
    level, cells,
    total: (scan.correlations || []).length,
    counts: { red: count('red'), amber: count('amber'), yellow: count('yellow'), none: count('none') },
  }
}
