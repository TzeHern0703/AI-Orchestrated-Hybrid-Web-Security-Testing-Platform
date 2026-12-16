import { render, screen, fireEvent, waitFor, within } from '@testing-library/react'
import { MemoryRouter, Routes, Route } from 'react-router-dom'
import { expect, test, vi, beforeEach } from 'vitest'
import scan from './fixtures/scan_juiceshop.json'

const LIST = [
  { scan_id: 's1', target: 'juiceshop', mode: 'fixed', status: 'done', created_at: '2026-12-16T03:00:00Z',
    started_at: '2026-12-16T03:00:00Z', finished_at: '2026-12-16T03:15:00Z', findings: 6, confirmed: 1, blackbox_only: 1, whitebox_only: 1 },
]
vi.mock('../api.js', () => ({
  getTargets: () => Promise.resolve({ targets: ['juiceshop', 'vampi'], modes: ['fixed', 'ai'] }),
  listScans: () => Promise.resolve(LIST),
  getScan: () => Promise.resolve({ ...scan, scan_id: 's1' }),
  createScan: vi.fn(() => Promise.resolve({ scan_id: 'new1' })),
}))
import Home from '../pages/Home.jsx'
import { createScan } from '../api.js'

beforeEach(() => vi.clearAllMocks())

function renderHome() {
  return render(<MemoryRouter initialEntries={['/']}><Routes>
    <Route path="/" element={<Home />} />
    <Route path="/scans/:id" element={<p>detail page</p>} />
  </Routes></MemoryRouter>)
}

test('each practice app is a card in plain language, with its current warning', async () => {
  renderHome()
  const card = (await screen.findByRole('heading', { name: 'OWASP Juice Shop' })).closest('li')
  expect(within(card).getByText('A pretend online shop that sells fruit juice.')).toBeDefined()
  expect(within(card).getByText('Database break-ins')).toBeDefined()
  // its latest finished check sets the warning shown on the card
  expect(await within(card).findByText('Red warning')).toBeDefined()
  expect(within(card).getByText('1 problem confirmed')).toBeDefined()
  // an app that has never been checked says so
  const vampi = screen.getByRole('heading', { name: 'VAmPI' }).closest('li')
  expect(within(vampi).getByText('Not checked yet')).toBeDefined()
})

test('starting a check uses the chosen mode and opens the new check', async () => {
  renderHome()
  await screen.findByRole('heading', { name: 'VAmPI' })
  fireEvent.click(screen.getByLabelText(/AI commander/))
  fireEvent.click(screen.getByRole('button', { name: /Check VAmPI with the ai commander/i }))
  await waitFor(() => expect(createScan).toHaveBeenCalledWith('vampi', 'ai'))
  expect(await screen.findByText('detail page')).toBeDefined()
})
