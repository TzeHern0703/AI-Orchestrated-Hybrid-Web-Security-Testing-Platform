const base = '/api'
async function getJSON(path) {
  const r = await fetch(base + path)
  if (!r.ok) throw new Error(`${r.status} ${r.statusText}`)
  return r.json()
}
async function postJSON(path, body) {
  const r = await fetch(base + path, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  })
  if (!r.ok) throw new Error(`${r.status}: ${await r.text()}`)
  return r.json()
}
export const listScans = () => getJSON('/scans')
export const getScan = (id) => getJSON(`/scans/${id}`)
export const getTargets = () => getJSON('/targets')
export const createScan = (target, mode) => postJSON('/scans', { target, mode })
export const cancelScan = (id) => postJSON(`/scans/${id}/cancel`, {})
export const getWire = (id, limit = 200) => getJSON(`/scans/${id}/wire?limit=${limit}`)
export const pcapUrl = (id) => `${base}/scans/${id}/pcap`

// Hepu: have the local model read the scan now, so the first question is fast.
export const warmHepu = (id) => postJSON(`/scans/${id}/hepu/warm`, {})

// Hepu: ask a question; the answer streams back as NDJSON {"delta"} lines.
export async function askHepu(id, messages, onDelta) {
  const r = await fetch(`${base}/scans/${id}/hepu`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ messages }),
  })
  if (!r.ok) throw new Error(`${r.status}: ${await r.text()}`)
  const reader = r.body.getReader()
  const dec = new TextDecoder()
  let buf = ''
  const handle = (line) => {
    if (!line.trim()) return
    const d = JSON.parse(line)
    if (d.error) throw new Error(d.error)
    if (d.delta) onDelta(d.delta)
  }
  for (;;) {
    const { value, done } = await reader.read()
    if (done) break
    buf += dec.decode(value, { stream: true })
    let i
    while ((i = buf.indexOf('\n')) >= 0) { handle(buf.slice(0, i)); buf = buf.slice(i + 1) }
  }
  handle(buf)
}
