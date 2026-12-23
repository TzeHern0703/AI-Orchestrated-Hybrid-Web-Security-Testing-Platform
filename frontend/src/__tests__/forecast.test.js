import { describe, it, expect } from 'vitest'
import { forecast, levelOf, rowOf } from '../forecast.js'
import scan from './fixtures/scan_juiceshop.json'

describe('levelOf: how sure x how bad -> warning level', () => {
  it('reserves red for a serious problem both checks agree on', () => {
    expect(levelOf('confirmed', 'high')).toBe('red')
    expect(levelOf('confirmed', 'critical')).toBe('red')
    expect(levelOf('blackbox_only', 'high')).toBe('amber')
    expect(levelOf('whitebox_only', 'high')).toBe('yellow')
  })
  it('never raises a warning for a minor, unproven result', () => {
    expect(levelOf('blackbox_only', 'low')).toBe('none')
    expect(levelOf('whitebox_only', 'info')).toBe('none')
    expect(levelOf('confirmed', 'info')).toBe('yellow')
  })
  it('maps severities onto three plain rows', () => {
    expect(['critical', 'high', 'medium', 'low', 'info'].map(rowOf))
      .toEqual(['serious', 'serious', 'moderate', 'minor', 'minor'])
  })
})

describe('forecast on a saved scan fixture', () => {
  const fc = forecast(scan)

  it('places every correlation in exactly one square', () => {
    const placed = Object.values(fc.cells).reduce((n, c) => n + c.items.length, 0)
    expect(placed).toBe(scan.correlations.length)
    expect(fc.total).toBe(scan.correlations.length)
  })

  it('puts the confirmed sqli in the red corner and sets the scan to red', () => {
    expect(fc.cells['serious:confirmed'].items.map((c) => c.type)).toEqual(['sqli'])
    expect(fc.level).toBe('red')
    expect(fc.counts.red).toBe(1)
  })

  it('is "clear" when nothing raises a warning, and "pending" while running', () => {
    expect(forecast({ ...scan, correlations: [] }).level).toBe('clear')
    expect(forecast({ ...scan, status: 'running' }).level).toBe('pending')
  })
})
