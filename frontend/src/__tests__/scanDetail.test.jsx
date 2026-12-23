import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { MemoryRouter, Routes, Route } from 'react-router-dom'
import { expect, test, vi, beforeEach } from 'vitest'

const SCAN = {
  scan_id: 'x', target: 'vampi', mode: 'ai', status: 'done',
  started_at: '2026-11-26T11:00:00Z', finished_at: '2026-11-26T11:08:30Z',
  findings: [
    { id: 'f1', tool: 'zap', type: 'sqli', source: 'blackbox', severity: 'high', endpoint: 'GET /users/v1/{username}', http_param: 'username' },
    { id: 'f2', tool: 'semgrep', type: 'sqli', source: 'whitebox', severity: 'high', file_path: 'models/user_model.py', line_no: 72 },
    { id: 'f3', tool: 'bandit', type: 'sqli', source: 'whitebox', severity: 'medium', file_path: 'models/user_model.py', line_no: 72 },
  ],
  correlations: [
    { id: 'c1', type: 'sqli', status: 'confirmed', confidence: 0.85, rationale: 'source matches a runtime detector finding',
      endpoint: 'GET /users/v1/{username}', file_path: 'models/user_model.py', line_no: 72, finding_ids: ['f1', 'f2', 'f3'] },
  ],
  correlation_summary: { by_status: { confirmed: 1, blackbox_only: 2, whitebox_only: 0 }, by_type: { sqli: { confirmed: 1 } } },
  tool_runs: [{ tool: 'zap', status: 'done', findings: 1 }],
  decision_log: [{ step: 1, action: 'run_zap', source: 'ai', outcome: 'zap done', reason: 'start detectors' }],
  bridge_comparison: {},
}
const WIRE = {
  packets: 1200, bytes: 480000, http_requests: 300,
  requests_by_tool: { zap: 290, nmap: 10 }, responses_by_class: { '2xx': 250, '5xx': 50 },
  recent_requests: [], payload_requests: [
    { ts: 1795663706.5, tool: 'zap', request: 'GET /users/v1/%27 HTTP/1.1', body: null, payload: true },
  ],
}
vi.mock('../api.js', () => ({
  getScan: () => Promise.resolve(SCAN),
  getWire: () => Promise.resolve(WIRE),
  pcapUrl: (id) => `/api/scans/${id}/pcap`,
  warmHepu: vi.fn(() => Promise.resolve({ ready: true })),
  askHepu: vi.fn(async (id, messages, onDelta) => {
    onDelta('There was **1** confirmed ')
    onDelta('SQL injection. <img src=x onerror=alert(1)>')
  }),
}))
import ScanDetail from '../pages/ScanDetail.jsx'
import { askHepu, warmHepu } from '../api.js'

beforeEach(() => { sessionStorage.clear(); vi.clearAllMocks() })

function renderDetail(path = '/scans/x') {
  return render(<MemoryRouter initialEntries={[path]}><Routes>
    <Route path="/scans/:id" element={<ScanDetail />} /></Routes></MemoryRouter>)
}
const openTab = (name) => fireEvent.click(screen.getByRole('tab', { name }))

test('the attack game is the default view', async () => {
  renderDetail()
  // the game intro, not the report, is what opens
  expect(await screen.findByRole('heading', { name: /Watch the AI capture the flag/i })).toBeDefined()
  expect(screen.getByRole('button', { name: /^Play$/ })).toBeDefined()
  expect(screen.getByRole('tab', { name: 'Watch the attack' }).getAttribute('aria-selected')).toBe('true')
  // header is always visible regardless of tab
  expect(screen.getByText('took 8m 30s', { exact: false })).toBeDefined()
})

test('the plain-language report is still available on the Details tab', async () => {
  renderDetail()
  fireEvent.click(await screen.findByRole('tab', { name: 'Details' }))
  expect(await screen.findByText(/an attacker could steal the entire database\. Fix before deploying\./i)).toBeDefined()
  expect(screen.getByRole('heading', { name: /Database break-in.*SQL injection/ })).toBeDefined()
  expect(screen.getAllByText('Red warning').length).toBeGreaterThan(0) // the forecast banner, now in Details
  expect(screen.getByText('Confirmed by both checks')).toBeDefined()
})

test('the full results view is still available on its own tab', async () => {
  renderDetail()
  await screen.findByText('Full results')
  openTab('Full results')
  expect(await screen.findByText('1 was confirmed')).toBeDefined()
})

test('correlation tab groups all three contributing tools + shows the rationale', async () => {
  renderDetail()
  await screen.findByText('Full results')
  openTab('Cross-check')
  expect(screen.getByText(/source matches a runtime detector finding/)).toBeDefined()
  expect(screen.getAllByText('semgrep').length).toBeGreaterThan(0)
  expect(screen.getAllByText('bandit').length).toBeGreaterThan(0)
})

test('the attack game replays the real check and ends on the confirmed cross-check', async () => {
  renderDetail() // the game is the default tab
  fireEvent.click(await screen.findByRole('button', { name: /^Play$/ })) // the intro's Play
  expect(await screen.findByText('Attack the website')).toBeDefined() // step 1 = zap, from the real record
  fireEvent.click(screen.getByRole('button', { name: 'Next' }))
  // the climax: the real confirmed vuln as loot, with the runtime <-> source evidence link
  expect(await screen.findByText(/Database break-in/)).toBeDefined()
  expect(screen.getByText('models/user_model.py:72')).toBeDefined() // the source side of the link
  expect(screen.getByText('GET /users/v1/{username}')).toBeDefined() // the runtime side
})

test('live console shows the AI decision and the captured request count', async () => {
  const { container } = renderDetail('/scans/x?tab=console')
  expect(await screen.findByText('run_zap')).toBeDefined()
  const wireLine = (await screen.findByText(/290 HTTP requests captured on the wire/)).closest('.t-line')
  // markers come from the stroke icon set, never text glyphs acting as icons
  expect(wireLine.querySelector('svg.icon')).not.toBeNull()
  expect(container.querySelector('.term').textContent).not.toMatch(/[≋↳]/)
})

test('traffic tab: captured payload request and pcap download', async () => {
  renderDetail()
  await screen.findByText('Full results')
  openTab('Network traffic')
  expect(await screen.findByText('GET /users/v1/%27 HTTP/1.1')).toBeDefined()
  expect(screen.getByText(/Download .pcap/).closest('a').getAttribute('href')).toBe('/api/scans/x/pcap')
})

test('Hepu: warms up, streams an answer, and renders it as text (never HTML)', async () => {
  const { container } = renderDetail()
  await screen.findByText('Full results')
  fireEvent.click(screen.getAllByRole('button', { name: /Ask Hepu/ })[0])
  await waitFor(() => expect(warmHepu).toHaveBeenCalledWith('x'))
  fireEvent.click(screen.getByRole('button', { name: 'Summarise this scan in plain English' }))
  expect(await screen.findByText(/SQL injection\./)).toBeDefined()
  expect(container.querySelector('.msg-assistant strong').textContent).toBe('1')
  expect(container.querySelector('.msg-assistant img')).toBeNull() // untrusted text stays text
  const [, messages] = askHepu.mock.calls[0]
  expect(messages).toEqual([{ role: 'user', content: 'Summarise this scan in plain English' }])
})
