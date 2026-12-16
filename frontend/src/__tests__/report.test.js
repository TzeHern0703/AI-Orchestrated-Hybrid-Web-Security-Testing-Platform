import { describe, it, expect } from 'vitest'
import { buildReport, vulnInfo } from '../report.js'
import scan from './fixtures/scan_juiceshop.json'

describe('buildReport on a saved scan fixture', () => {
  const r = buildReport(scan)

  it('gives an action-required verdict naming the real-world impact', () => {
    expect(r.verdict_level).toBe('action_required')
    expect(r.headline).toMatch(/^1 confirmed, exploitable vulnerability/)
    expect(r.headline.toLowerCase()).toContain('database')
    expect(r.headline).toContain('Fix before deploying.')
  })

  it('produces one confirmed card with impact, fix, proof and where', () => {
    expect(r.confirmed_count).toBe(1)
    expect(r.vulns).toHaveLength(1)
    const v = r.vulns[0]
    expect(v.type).toBe('sqli')
    expect(v.name).toBe('SQL injection')
    expect(v.severity).toBe('high')
    expect(v.impact.toLowerCase()).toContain('database')
    expect(v.fix.toLowerCase()).toContain('parameteris') // "parameterised queries"
    expect(v.endpoint).toBe('GET /rest/products/search')
    expect(v.http_param).toBe('q')
    expect(v.file_path).toBe('routes/search.ts')
    expect(v.line_no).toBe(23)
    expect(v.tools).toEqual(['semgrep', 'sqlmap', 'zap'])
    expect(v.trust).toMatch(/live exploit and matching source code — not a guess/)
  })

  it('surfaces the strongest runtime proof (the sqlmap-extracted detail)', () => {
    const { proof } = r.vulns[0]
    expect(proof.tool).toBe('sqlmap')
    expect(proof.exploit_proven).toBe(true)
    expect(proof.detail).toContain('SQLite')
    expect(proof.label).toContain('proven by a live exploit')
  })

  it('counts lower-priority findings screened out, excluding recon', () => {
    // xss (blackbox_only) + codefixes sqli (whitebox_only) = 2; nmap open_port is not a vuln class
    expect(r.screened_out).toBe(2)
    expect(r.total_findings).toBe(6)
    expect(r.high_severity).toBe(4)
  })

  it('reports the scan duration in seconds', () => {
    expect(r.scan_seconds).toBe(930) // 15m 30s
  })
})

describe('buildReport when nothing is confirmed', () => {
  const r = buildReport({
    status: 'done', target: 'demo',
    findings: [
      { id: 'x', type: 'xss', source: 'blackbox', tool: 'zap', endpoint: 'GET /a', severity: 'medium', confidence: 0.5 },
    ],
    correlations: [
      { id: 'c', type: 'xss', status: 'blackbox_only', confidence: 0.5, endpoint: 'GET /a', finding_ids: ['x'] },
    ],
  })

  it('gives a reassuring (but honest) verdict with no cards', () => {
    expect(r.verdict_level).toBe('clear')
    expect(r.confirmed_count).toBe(0)
    expect(r.vulns).toEqual([])
    expect(r.screened_out).toBe(1)
    expect(r.headline).toMatch(/No confirmed, exploitable vulnerabilities/)
  })
})

describe('buildReport while a scan is still running', () => {
  it('reports a pending verdict', () => {
    const r = buildReport({ status: 'running', target: 'demo', findings: [], correlations: [] })
    expect(r.verdict_level).toBe('pending')
    expect(r.complete).toBe(false)
    expect(r.headline).toMatch(/in progress/i)
  })
})

describe('vulnInfo', () => {
  it('maps a known type to a human name, impact and fix', () => {
    expect(vulnInfo('command_injection').name).toBe('OS command injection')
    expect(vulnInfo('command_injection').fix.length).toBeGreaterThan(0)
  })
  it('falls back for an unmapped type', () => {
    const info = vulnInfo('totally_unknown_type')
    expect(info.name).toBe('Security vulnerability')
    expect(info.impact).toBeTruthy()
    expect(info.fix).toBeTruthy()
  })
})
