import { describe, it, expect } from 'vitest'
import { runStats, cracksAt, fmtSeconds } from '../flagrun.js'
import { buildBeats } from '../watch.js'

const scan = {
  status: 'done', target: 'juiceshop', started_at: '2026-12-01T10:00:00Z', finished_at: '2026-12-01T10:12:30Z',
  findings: [
    { id: 'a', tool: 'nmap', type: 'open_port', source: 'blackbox', service: 'x' },
    { id: 'b', tool: 'zap', type: 'sqli', source: 'blackbox', endpoint: 'GET /s', severity: 'high' },
    { id: 'c', tool: 'zap', type: 'xss', source: 'blackbox', endpoint: 'GET /x', severity: 'medium' },
    { id: 'd', tool: 'semgrep', type: 'sqli', source: 'whitebox', file_path: 'routes/s.ts', line_no: 9 },
  ],
  tool_runs: [
    { tool: 'nmap', status: 'done', findings: 1 }, { tool: 'zap', status: 'done', findings: 2 },
    { tool: 'semgrep', status: 'done', findings: 1 }, { tool: 'correlation', status: 'done', findings: 2 },
  ],
  correlations: [
    { id: 'c1', status: 'confirmed', type: 'sqli', endpoint: 'GET /s', file_path: 'routes/s.ts', line_no: 9, finding_ids: ['b', 'd'] },
    { id: 'c2', status: 'blackbox_only', type: 'xss', endpoint: 'GET /x', finding_ids: ['c'] },
  ],
}

describe('runStats: every number comes from the scan record', () => {
  const s = runStats(scan)
  it('reports findings, issues, confirmed, filtered and time', () => {
    expect(s.findings).toBe(4)      // all tool findings
    expect(s.issues).toBe(2)        // correlations
    expect(s.confirmed).toBe(1)     // confirmed correlations
    expect(s.filtered).toBe(1)      // the xss issue, not confirmed by both sides
    expect(s.seconds).toBe(750)     // 12m 30s
  })
  it('is all-zero / null for an empty scan', () => {
    expect(runStats({ status: 'done' })).toEqual({ findings: 0, issues: 0, confirmed: 0, filtered: 0, seconds: null })
  })
})

describe('cracksAt: cracks track real "found" steps, capped at 4', () => {
  const beats = buildBeats({ ...scan, mode: 'fixed' })
  it('grows one crack per step that found something', () => {
    // nmap(found) zap(found) semgrep(found) then the cross beat
    expect(cracksAt(beats, 0)).toBe(1)
    expect(cracksAt(beats, 1)).toBe(2)
    expect(cracksAt(beats, 2)).toBe(3)
  })
  it('never exceeds four', () => {
    const many = Array.from({ length: 9 }, (_, i) => ({ kind: 'step', outcome: 'found' }))
    expect(cracksAt(many, 8)).toBe(4)
  })
})

describe('fmtSeconds', () => {
  it('formats mm ss', () => {
    expect(fmtSeconds(750)).toBe('12m 30s')
    expect(fmtSeconds(45)).toBe('45s')
    expect(fmtSeconds(null)).toBe('—')
  })
})
