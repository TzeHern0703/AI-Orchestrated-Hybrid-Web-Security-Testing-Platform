import { describe, it, expect } from 'vitest'
import { buildBeats, plainSummary, brief, phasesUsed } from '../watch.js'

const findings = [
  { id: 'a', tool: 'nmap', type: 'open_port', source: 'blackbox' },
  { id: 'b', tool: 'zap', type: 'sqli', source: 'blackbox' },
  { id: 'c', tool: 'zap', type: 'xss', source: 'blackbox' },
  { id: 'd', tool: 'zap', type: 'xss', source: 'blackbox' },
  { id: 'e', tool: 'semgrep', type: 'sqli', source: 'whitebox' },
]
const base = {
  status: 'done', findings,
  tool_runs: [
    { tool: 'nmap', status: 'done', findings: 1 }, { tool: 'gobuster', status: 'failed', findings: 0 },
    { tool: 'zap', status: 'done', findings: 3 }, { tool: 'semgrep', status: 'done', findings: 1 },
    { tool: 'correlation', status: 'done', findings: 3 },
  ],
  correlations: [
    { id: 'c1', status: 'confirmed', type: 'sqli', finding_ids: ['b', 'e'] },
    { id: 'c2', status: 'blackbox_only', type: 'xss', finding_ids: ['c', 'd'] },
  ],
}

describe('buildBeats: the replay comes only from the scan record', () => {
  it('fixed mode: one beat per tool run, in order, then the cross-check', () => {
    const beats = buildBeats({ ...base, mode: 'fixed' })
    expect(beats.map((b) => b.tool)).toEqual(['nmap', 'gobuster', 'zap', 'semgrep', 'correlation'])
    expect(beats.map((b) => b.outcome)).toEqual(['found', 'blocked', 'found', 'found', 'found'])
    expect(beats.map((b) => b.collected)).toEqual([1, 1, 4, 5, 5]) // running total of real findings
    expect(beats[0].source).toBe('pipeline')
    const cross = beats.at(-1)
    expect(cross.kind).toBe('cross')
    expect([cross.issues, cross.found]).toEqual([2, 1])
  })

  it('ai mode: follows the decision log and shows the AI\'s own reason', () => {
    const beats = buildBeats({ ...base, mode: 'ai', decision_log: [
      { step: 1, tool: 'zap', source: 'ai', narration: 'The search box looks risky, so I attack the site first.' },
      { step: 2, action: 'finish', tool: null, source: 'ai' },
      { step: 3, tool: 'nmap', source: 'fallback', narration: '' },
    ] })
    expect(beats.map((b) => b.tool)).toEqual(['zap', 'nmap', 'correlation'])
    expect(beats[0].why).toMatch(/search box looks risky/)
    expect(beats[1].why).toMatch(/open doors/) // no reason logged -> plain description of the step
  })

  it('a running check has no cross-check beat yet', () => {
    expect(buildBeats({ ...base, mode: 'fixed', status: 'running' }).some((b) => b.kind === 'cross')).toBe(false)
  })

  it('only lists phases that actually ran', () => {
    const names = phasesUsed(buildBeats({ ...base, mode: 'fixed' })).map((p) => p.name)
    expect(names).toEqual(['Look around', 'Hunt for weak spots', 'Read the code', 'Cross-check'])
  })
})

describe('plain wording', () => {
  it('summarises a step from its real counts in the page\'s plain vocabulary', () => {
    expect(plainSummary('zap', findings, 'done')).toBe('Found 3: 2 script injections, 1 database break-in.')
    expect(plainSummary('gobuster', findings, 'failed')).toBe("This step didn't finish.")
    expect(plainSummary('hydra', findings, 'done')).toBe('Nothing found here.')
    // singular forms for kinds whose plain name is a phrase ("1 leaky detail", not "1 leaky details")
    expect(plainSummary('g', [{ tool: 'g', type: 'info_disclosure' }, { tool: 'g', type: 'content_discovery' },
      { tool: 'g', type: 'content_discovery' }], 'done')).toBe('Found 3: 2 hidden pages, 1 leaky detail.')
  })

  it('lists phases in the order an AI run actually took them, and labels the cross-check as always running', () => {
    const beats = buildBeats({ ...base, mode: 'ai', decision_log: [
      { tool: 'semgrep', source: 'ai' }, { tool: 'nmap', source: 'ai' }, { tool: 'zap', source: 'ai' },
    ] })
    expect(phasesUsed(beats).map((p) => p.name)).toEqual(['Read the code', 'Look around', 'Hunt for weak spots', 'Cross-check'])
    expect(beats.at(-1).source).toBe('engine')
  })

  it('keeps narration to two sentences', () => {
    const b = brief('One. Two. Three is long and technical.')
    expect(b.short).toBe('One. Two.')
    expect(b.more).toBe(true)
  })
})
