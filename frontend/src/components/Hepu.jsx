import React, { useEffect, useRef, useState } from 'react'
import { askHepu, warmHepu } from '../api.js'
import Icon from './Icon.jsx'

// Hepu: a read-only assistant that explains a scan in plain English. It runs on the local
// model via the backend and can't start scans or change anything.

const SUGGEST_DONE = [
  'Summarise this scan in plain English',
  'Explain the confirmed vulnerabilities simply',
  'What should be fixed first?',
  'Why are some findings only black-box or white-box?',
]
const SUGGEST_RUNNING = ['What has happened so far?', 'What is the scan doing right now?']
const SUGGEST_AI = 'Why did the AI commander choose these tools?'

function load(key) {
  try { return JSON.parse(sessionStorage.getItem(key) || '[]') } catch { return [] }
}
function save(key, msgs) {
  try { sessionStorage.setItem(key, JSON.stringify(msgs.filter((m) => !m.pending))) } catch { /* private mode */ }
}

// Tiny SAFE formatter: answers can quote text that came from the tested app, so we never
// inject HTML. Handles bullets, numbered lists, **bold** and `code` as React nodes.
function inline(text) {
  return text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).filter(Boolean).map((part, i) => {
    if (part.startsWith('**') && part.endsWith('**')) return <strong key={i}>{part.slice(2, -2)}</strong>
    if (part.startsWith('`') && part.endsWith('`')) return <code key={i}>{part.slice(1, -1)}</code>
    return <React.Fragment key={i}>{part}</React.Fragment>
  })
}
export function Formatted({ text }) {
  const blocks = []
  let list = null
  text.split('\n').forEach((raw, i) => {
    const line = raw.trimEnd()
    const m = /^\s*(?:[-*•]|\d+[.)])\s+(.*)$/.exec(line)
    if (m) {
      if (!list) { list = []; blocks.push(<ul key={'l' + i}>{list}</ul>) }
      list.push(<li key={i}>{inline(m[1])}</li>)
    } else {
      list = null
      if (line.trim()) blocks.push(<p key={i}>{inline(line)}</p>)
    }
  })
  return <>{blocks}</>
}

export default function Hepu({ scan, open, onClose }) {
  const key = 'hepu:' + scan.scan_id
  const [msgs, setMsgs] = useState(() => load(key))
  const [input, setInput] = useState('')
  const [busy, setBusy] = useState(false)
  const [warm, setWarm] = useState('idle') // idle | warming | ready | error
  const bottom = useRef(null)
  const running = scan.status === 'queued' || scan.status === 'running'

  useEffect(() => { save(key, msgs) }, [key, msgs])
  useEffect(() => { bottom.current?.scrollIntoView?.({ block: 'end' }) }, [msgs, open])
  useEffect(() => {
    if (!open || warm !== 'idle') return
    setWarm('warming')
    warmHepu(scan.scan_id).then(() => setWarm('ready')).catch(() => setWarm('error'))
  }, [open, warm, scan.scan_id])

  async function send(text) {
    const q = text.trim()
    if (!q || busy) return
    setInput('')
    const history = [...msgs.filter((m) => !m.error), { role: 'user', content: q }]
    setMsgs([...history, { role: 'assistant', content: '', pending: true }])
    setBusy(true)
    const patchLast = (fn) => setMsgs((m) => { const c = [...m]; c[c.length - 1] = fn({ ...c[c.length - 1] }); return c })
    try {
      await askHepu(scan.scan_id, history.map(({ role, content }) => ({ role, content })),
        (delta) => patchLast((last) => ({ ...last, content: last.content + delta })))
      patchLast((last) => ({ ...last, pending: false }))
      setWarm('ready')
    } catch (e) {
      patchLast(() => ({ role: 'assistant', content: e.message, error: true }))
    } finally {
      setBusy(false)
    }
  }

  const suggestions = [...(running ? SUGGEST_RUNNING : SUGGEST_DONE), ...(scan.mode === 'ai' ? [SUGGEST_AI] : [])]
  const statusLine = {
    idle: '', ready: 'Ready',
    warming: 'Reading the scan… (the first time can take up to a minute)',
    error: "Can't reach the local AI model. Is Ollama running?",
  }[warm]

  return (
    <aside className={'hepu' + (open ? ' hepu-open' : '')} aria-hidden={!open} aria-label="Hepu assistant">
      <header className="hepu-head">
        <span className="hepu-avatar" aria-hidden>H</span>
        <div className="hepu-title">
          <b>Hepu</b>
          <span className={'hepu-status hepu-' + warm}>{statusLine || 'Explains this scan in plain English'}</span>
        </div>
        {msgs.length > 0 && <button className="btn-ghost small" onClick={() => setMsgs([])} disabled={busy}>Clear</button>}
        <button className="icon-btn" onClick={onClose} aria-label="Close Hepu"><Icon name="close" /></button>
      </header>

      <div className="hepu-body">
        {msgs.length === 0 && (
          <div className="hepu-hello">
            <p>Hi, I'm <b>Hepu</b>. I've read this <b>{scan.target}</b> scan and can explain what happened,
              what was found and what it means. Ask me anything, or pick a question:</p>
          </div>
        )}
        {msgs.map((m, i) => (
          <div key={i} className={'msg msg-' + m.role + (m.error ? ' msg-error' : '')}>
            {m.role === 'assistant' && !m.error
              ? (m.content ? <Formatted text={m.content} /> : <span className="typing"><i /><i /><i /></span>)
              : m.content}
          </div>
        ))}
        {!busy && (
          <div className="hepu-suggest">
            {suggestions.map((s) => <button key={s} className="chip-btn" onClick={() => send(s)}>{s}</button>)}
          </div>
        )}
        <div ref={bottom} />
      </div>

      <form className="hepu-input" onSubmit={(e) => { e.preventDefault(); send(input) }}>
        <textarea rows={2} value={input} placeholder="Ask Hepu about this scan…" maxLength={1500}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(input) } }} />
        <button className="btn" type="submit" disabled={busy || !input.trim()}>{busy ? '…' : 'Send'}</button>
      </form>
      <p className="hepu-foot">Hepu only explains — it can't run scans or change anything. Answers come from a small
        local model and can be wrong, so check the evidence.</p>
    </aside>
  )
}
