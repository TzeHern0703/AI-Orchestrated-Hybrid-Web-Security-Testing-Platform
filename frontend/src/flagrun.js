// The "Watch the attack" game view, driven by a REAL scan record — not a script. These are the
// pure helpers (no I/O, no React) so they can be unit-tested. Every number here is read from the
// scan; nothing is invented. The game's beats reuse buildBeats() from watch.js (the same real
// step list the step-by-step view uses); this module adds the real headline numbers and the
// climax (the cross-check) classification.
// The real numbers that replace the game's fake scoreboard (score / rank / "CODE 7-3-9" /
// "SCOREBOARD #12→#3"). Each comes straight from the scan record, in ONE unit: findings are
// grouped into issues (correlations); an issue is either confirmed by both sides or not.
export function runStats(scan) {
  if (!scan) return { findings: 0, issues: 0, confirmed: 0, filtered: 0, seconds: null }
  const correlations = scan.correlations || []
  const confirmed = correlations.filter((c) => c.status === 'confirmed').length
  const started = scan.started_at ? new Date(scan.started_at).getTime() : null
  const finished = scan.finished_at ? new Date(scan.finished_at).getTime() : null
  return {
    findings: (scan.findings || []).length,
    issues: correlations.length,
    confirmed,
    filtered: Math.max(0, correlations.length - confirmed), // issues not confirmed by both sides
    seconds: started && finished ? Math.round((finished - started) / 1000) : null,
  }
}

// How many "hits" the vault shows so far: one crack per real step that FOUND something, capped at
// the 4 crack paths the art has. Honest — cracks track real findings, never a fake damage meter.
export function cracksAt(beats, idx) {
  let n = 0
  for (let i = 0; i <= idx && i < beats.length; i++) {
    const b = beats[i]
    if (b.kind === 'step' && b.outcome === 'found') n++
  }
  return Math.min(4, n)
}

// mm:ss for the time-taken stat.
export function fmtSeconds(s) {
  if (s == null) return '—'
  const m = Math.floor(s / 60)
  const r = s % 60
  return m ? `${m}m ${String(r).padStart(2, '0')}s` : `${r}s`
}
