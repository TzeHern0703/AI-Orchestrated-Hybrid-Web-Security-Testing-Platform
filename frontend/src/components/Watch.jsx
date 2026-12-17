import React, { useEffect, useMemo, useRef, useState } from 'react'
import Icon from './Icon.jsx'
import { WarningBadge } from './Forecast.jsx'
import { buildBeats, phasesUsed, brief } from '../watch.js'
import { LEVELS } from '../forecast.js'

// "Watch it work": the scan replayed step by step from its REAL record, or followed live while
// it runs. Inspired by a scripted game demo, but every line here comes from the scan itself.

const SRC = { ai: 'AI choice', fallback: 'standard checklist (fallback)', pipeline: 'standard checklist', engine: 'always runs' }
const BEAT_MS = 4200

function useReducedMotion() {
  const [r] = useState(() => { try { return window.matchMedia('(prefers-reduced-motion: reduce)').matches } catch { return false } })
  return r
}

// Counts up to `value` (instant under reduced motion).
function useCountUp(value, instant) {
  const [shown, setShown] = useState(value)
  const from = useRef(value)
  useEffect(() => {
    if (instant || typeof requestAnimationFrame === 'undefined') { setShown(value); from.current = value; return undefined }
    const a = from.current, start = performance.now(), dur = 700
    let raf
    const tick = (now) => {
      const p = Math.min(1, (now - start) / dur), e = 1 - Math.pow(1 - p, 3)
      setShown(Math.round(a + (value - a) * e))
      if (p < 1) raf = requestAnimationFrame(tick); else from.current = value
    }
    raf = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(raf)
  }, [value, instant])
  return shown
}

function outcomeLine(b) {
  if (b.kind === 'cross') {
    return b.found
      ? `Both sides agree on ${b.found} ${b.found === 1 ? 'problem' : 'problems'}. ${b.issues - b.found} other ${b.issues - b.found === 1 ? 'issue is' : 'issues are'} set aside.`
      : `No issue was confirmed by both sides. All ${b.issues} ${b.issues === 1 ? 'issue is' : 'issues are'} set aside as unproven.`
  }
  if (b.outcome === 'blocked') return "That step didn't finish, so the check moved on to the next one."
  if (b.outcome === 'nothing') return 'Nothing found here. Moving on.'
  const top = b.kinds.slice(0, 3).map((k) => `${k.n} ${k.label}`).join(', ')
  return `Found ${b.found}: ${top}${b.kinds.length > 3 ? ', and more' : ''}.`
}

export default function WatchView({ scan, report, fc }) {
  const beats = useMemo(() => buildBeats(scan), [scan])
  const phases = useMemo(() => phasesUsed(beats), [beats])
  const running = scan.status === 'queued' || scan.status === 'running'
  const reduced = useReducedMotion()
  const [idx, setIdx] = useState(running ? beats.length - 1 : -1)
  const [playing, setPlaying] = useState(false)
  const [speed, setSpeed] = useState(1)

  // live: always follow the newest step
  useEffect(() => { if (running) setIdx(beats.length - 1) }, [running, beats.length])
  // replay: advance while playing
  useEffect(() => {
    if (!playing || running) return undefined
    if (idx >= beats.length - 1) { setPlaying(false); return undefined }
    const t = setTimeout(() => setIdx((i) => i + 1), (idx < 0 ? 900 : BEAT_MS) / speed)
    return () => clearTimeout(t)
  }, [playing, idx, beats.length, speed, running])

  const b = idx >= 0 ? beats[idx] : null
  const collected = useCountUp(b ? b.collected : 0, reduced)
  const atEnd = !running && b?.kind === 'cross'
  const nowPhase = b ? b.phase : null
  const nowAt = phases.findIndex((p) => p.key === nowPhase)

  if (!beats.length) {
    return <section className="panel"><div className="panel-b"><p className="empty-report"><Icon name="clock" />
      <span>{running ? 'The check is starting. Its first step appears here as soon as it begins.' : 'This check has no recorded steps to replay.'}</span></p></div></section>
  }

  return (
    <section className="watch panel" aria-label="Watch the check, step by step">
      <ol className="w-phases">
        {phases.map((p, i) => {
          const state = p.key === nowPhase ? 'now' : i < nowAt ? 'done' : ''
          return (
            <li key={p.key} className={'w-phase' + (state ? ' w-' + state : '')}>
              <span className="w-pdot" aria-hidden>{state === 'done' ? <Icon name="check" /> : null}</span>
              <span className="w-pname">{p.name}</span>
            </li>
          )
        })}
      </ol>
      {b && <p className="w-phase-now">Now: <b>{phases[nowAt]?.name}</b></p>}

      <div className="w-stage">
        <div className="w-say" aria-live="polite">
          {!b ? (
            <div className="w-intro">
              <h3>Replay this check, step by step</h3>
              <p>See what was tried, in order, why each step was chosen, and what it turned up, ending with the cross-check
                that decides what is real. Everything shown comes from this check's own record.</p>
              <button className="btn btn-lg" onClick={() => { setIdx(0); setPlaying(true) }}><Icon name="play" />Play</button>
              <p className="w-demo">Want the animated version? <a href="/flag-capture.html">Watch the flag-capture demo</a> (a scripted animation, not this check's data).</p>
            </div>
          ) : (
            <div className="w-beat" key={idx}>
              <div className="w-beat-h">
                <span className="w-count">{running ? 'Now' : `Step ${idx + 1} of ${beats.length}`}</span>
                <h3>{b.name}</h3>
                <span className={'t-src t-src-' + b.source}>{SRC[b.source] || b.source}</span>
                {running && <span className="w-live"><span className="pulse" aria-hidden />Live</span>}
              </div>
              <p className="w-why">{brief(b.why).short}</p>
              <p className={'w-out w-out-' + b.outcome}>
                <Icon name={b.outcome === 'blocked' ? 'cross' : b.outcome === 'nothing' ? 'arrow' : b.kind === 'cross' ? 'link' : 'check'} />
                <span>{outcomeLine(b)}</span>
              </p>
              <p className="w-tool">{b.tool}{b.seconds != null ? ` · took ${b.seconds}s` : ''}</p>
            </div>
          )}
        </div>

        {atEnd ? (
          <aside className="w-tally w-tally-end" aria-label="What the cross-check decided">
            <p className="w-lead" key="lead"><b>{scan.findings.length}</b> findings <Icon name="arrow" /> <b>{b.issues}</b> issues <Icon name="arrow" /></p>
            <span className={'w-conf w-conf-' + (b.found ? fc.level : 'none')} key="conf">{b.found || 'None'}</span>
            <span className="w-tally-l">{b.found === 1 ? 'problem' : 'problems'} confirmed by both checks</span>
          </aside>
        ) : b && (
          <aside className="w-tally" aria-label="Findings so far">
            <span className="w-tally-n">{collected}</span>
            <span className="w-tally-l">{b.collected === 1 ? 'finding' : 'findings'} collected so far. Most will be set aside at the cross-check.</span>
          </aside>
        )}
      </div>

      {atEnd && (
        <div className="w-final">
          <div className="w-final-h">
            <WarningBadge level={fc.level} />
            <span>{LEVELS[fc.level]?.action}</span>
          </div>
          {report.vulns.length > 0 ? (
            <ul className="w-caught">
              {report.vulns.map((v, i) => (
                <li key={i} className="w-caught-item" style={{ animationDelay: (reduced ? 0 : i * 260) + 'ms' }}>
                  <b>{v.plain} <span className="tech-name">({v.name})</span></b>
                  <div className="where">
                    <div className="where-side where-live"><span className="where-k">Seen while attacking</span>
                      <code>{v.endpoint}{v.http_param ? ` (${v.http_param})` : ''}</code></div>
                    <span className="where-link" aria-label="matches"><Icon name="link" /></span>
                    <div className="where-side where-code"><span className="where-k">Found in the code</span>
                      <code>{v.file_path}{v.line_no ? `:${v.line_no}` : ''}</code></div>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="w-none">Nothing was confirmed by both checks. That is a real result too: the tools found alerts, but none
              could be proven from both sides.</p>
          )}
        </div>
      )}

      {!running && b && (
        <div className="w-controls">
          <div className="w-buttons">
            <div className="w-nav">
              <button className="btn-ghost" onClick={() => { setPlaying(false); setIdx((i) => Math.max(-1, i - 1)) }} disabled={idx < 0}>Previous</button>
              <button className="btn" onClick={() => { if (idx >= beats.length - 1) setIdx(-1); setPlaying((p) => !p) }}>
                <Icon name={playing ? 'pause' : 'play'} />{playing ? 'Pause' : idx >= beats.length - 1 ? 'Replay' : 'Play'}</button>
              <button className="btn-ghost" onClick={() => { setPlaying(false); setIdx((i) => Math.min(beats.length - 1, i + 1)) }} disabled={idx >= beats.length - 1}>Next</button>
            </div>
            <div className="w-extra">
              <button className="btn-ghost" onClick={() => { setPlaying(false); setIdx(-1) }} aria-label="Back to the start"><Icon name="back" />Start</button>
              <button className="btn-ghost" onClick={() => setSpeed((s) => (s === 1 ? 2 : 1))} aria-label={`Playback speed ${speed} times`}>{speed}× speed</button>
            </div>
          </div>
          <ol className="w-track" aria-label="Jump to a step">
            {beats.map((x, i) => (
              <li key={i}>
                <button type="button" className={'w-seg w-seg-' + x.outcome + (i === idx ? ' w-seg-on' : i < idx ? ' w-seg-past' : '')}
                  onClick={() => { setPlaying(false); setIdx(i) }} aria-label={`Step ${i + 1}: ${x.name}, ${x.outcome === 'found' ? 'found something' : x.outcome === 'blocked' ? "didn't finish" : 'found nothing'}`}
                  aria-current={i === idx ? 'step' : undefined} title={x.name} />
              </li>
            ))}
          </ol>
        </div>
      )}
    </section>
  )
}
