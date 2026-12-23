import React, { useEffect, useMemo, useRef, useState } from 'react'
import Icon from './Icon.jsx'
import { buildBeats, phasesUsed } from '../watch.js'
import { runStats, cracksAt, fmtSeconds } from '../flagrun.js'
import { LEVELS } from '../forecast.js'

// "Watch the attack" — the Flagrunner game wired to a REAL scan. The AI drone runs the real
// tools from this check's record, the vault cracks as real findings land, and it breaks open at
// the real moment a vulnerability is CONFIRMED by both sides (the cross-check, the research
// contribution). Every number comes from the scan; nothing here is invented. Replays a finished
// check (seekable) or follows a running one live. The scripted sample lives at /flag-capture.html.

const SRC = { ai: 'AI choice', fallback: 'standard checklist (fallback)', pipeline: 'standard checklist', engine: 'always runs' }
const BEAT_MS = 4200

function useReducedMotion() {
  const [r] = useState(() => { try { return window.matchMedia('(prefers-reduced-motion: reduce)').matches } catch { return false } })
  return r
}

// A spoken one-liner for the drone's bubble, from the beat's real counts.
function bubbleLine(b) {
  if (b.kind === 'cross') {
    return b.found ? `Cracked it — ${b.found} confirmed by both sides!` : 'Nothing could be confirmed from both sides.'
  }
  if (b.outcome === 'blocked') return "That step didn't finish — moving on."
  if (b.outcome === 'nothing') return 'Nothing here. Next.'
  const top = b.kinds.slice(0, 2).map((k) => `${k.n} ${k.label}`).join(', ')
  return `Found ${b.found}: ${top}${b.kinds.length > 2 ? ', and more' : ''}.`
}
const moodOf = (b) => {
  if (!b) return 'happy'
  if (b.kind === 'cross') return b.found ? 'happy' : 'sad'
  return b.outcome === 'found' ? 'focus' : b.outcome === 'blocked' ? 'sad' : 'normal'
}

export default function FlagRun({ scan, report, fc }) {
  const beats = useMemo(() => buildBeats(scan), [scan])
  const phases = useMemo(() => phasesUsed(beats), [beats])
  const stats = useMemo(() => runStats(scan), [scan])
  const running = scan.status === 'queued' || scan.status === 'running'
  const reduced = useReducedMotion()
  const [idx, setIdx] = useState(running ? beats.length - 1 : -1)
  const [playing, setPlaying] = useState(false)
  const [speed, setSpeed] = useState(1)
  const [pulse, setPulse] = useState(0) // bumps on each "found"/breach beat to retrigger the attack FX

  // live: follow the newest beat
  useEffect(() => { if (running) setIdx(beats.length - 1) }, [running, beats.length])
  // replay: advance while playing
  useEffect(() => {
    if (!playing || running) return undefined
    if (idx >= beats.length - 1) { setPlaying(false); return undefined }
    const t = setTimeout(() => setIdx((i) => i + 1), (idx < 0 ? 900 : BEAT_MS) / speed)
    return () => clearTimeout(t)
  }, [playing, idx, beats.length, speed, running])

  const b = idx >= 0 ? beats[idx] : null
  const atCross = b?.kind === 'cross'
  const breached = atCross && b.found > 0
  const cracks = b ? cracksAt(beats, idx) : 0

  useEffect(() => { if (b && (b.outcome === 'found' || atCross)) setPulse((p) => p + 1) }, [idx]) // eslint-disable-line react-hooks/exhaustive-deps

  if (!beats.length) {
    return (
      <div className="fr fr-empty">
        <p className="empty-report"><Icon name="clock" />
          <span>{running ? 'The check is starting — the attack appears here as soon as the first tool runs.'
            : 'This check has no recorded steps to replay. '}
            {!running && <>See the <a href="/flag-capture.html">scripted sample animation</a> instead.</>}</span></p>
      </div>
    )
  }

  const nowPhaseIdx = b ? phases.findIndex((p) => p.key === b.phase) : -1
  const collected = b ? b.collected : 0
  const confColor = breached ? ('fr-c-' + fc.level) : 'fr-c-none'

  return (
    <div className={'fr' + (breached ? ' fr-open' : '')}>
      <div className="fr-hud">
        <span className="fr-hud-l">AI RUN · {scan.target}
          {running && <span className="fr-live"><i />LIVE</span>}</span>
        <span className="fr-hud-r">Findings collected <b>{collected}</b></span>
      </div>

      <ol className="fr-steps" aria-label="Stages of the attack">
        {phases.map((p, i) => (
          <li key={p.key} className={'fr-step' + (i === nowPhaseIdx ? ' now' : i < nowPhaseIdx ? ' done' : '')}>
            <span className="fr-dot" aria-hidden>{i < nowPhaseIdx ? <Icon name="check" /> : i + 1}</span>
            <span className="fr-sname">{p.name}</span>
          </li>
        ))}
      </ol>

      <div className="fr-stage">
        <div className="fr-floor" aria-hidden><svg preserveAspectRatio="none"><defs>
          <pattern id="frgp" width="48" height="48" patternUnits="userSpaceOnUse"><path d="M48 0H0V48" /></pattern>
        </defs><rect width="100%" height="100%" fill="url(#frgp)" /></svg></div>
        <div className="fr-horizon" aria-hidden />
        <span className="cap fr-sky">TARGET · {scan.target}</span>

        <div className={'fr-arena' + (breached ? ' boomed' : '')}>
          <div className={'fr-drone-wrap' + (b && b.outcome === 'found' ? ' firing' : '')}>
            {b && <div className="fr-bubble show"><span className="who">FLAGRUNNER AI</span><span>{bubbleLine(b)}</span></div>}
            <Drone mood={moodOf(b)} cheer={breached} />
            <span className="fr-tagline">AI AGENT</span>
          </div>

          {b && b.outcome === 'found' && b.kind === 'step' && <span className="fr-beam" key={'beam' + pulse} aria-hidden />}

          <div className="fr-vault">
            <div className="fr-shadow" aria-hidden />
            <div className="fr-scene"><div className="fr-world">
              <div className={'fr-cube h' + cracks + (breached ? ' fr-cube-open' : '') + (b && b.outcome === 'found' ? ' jolt' : '')}>
                <Cube />
              </div>
              <div className={'fr-token' + (breached ? ' up' : '')} aria-hidden>
                <svg viewBox="0 0 24 24"><path d="M6 21V3.5M6 4h11l-2.5 4L17 12H6" fill="none" stroke="var(--fr-gold)" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" /></svg>
              </div>
            </div></div>
          </div>
        </div>

        {breached && <span className="fr-breachflash" key={'flash' + pulse} aria-hidden />}
      </div>

      {b && (
        <div className="fr-caption" aria-live="polite">
          <span className={'fr-captag t-src-' + b.source}>{SRC[b.source] || b.source}</span>
          <div className="fr-capbody">
            <div className="fr-captitle">{b.kind === 'cross' ? 'Cross-check — do both sides agree?' : b.name}</div>
            <div className="fr-captext">{b.why}</div>
          </div>
        </div>
      )}

      {!b && (
        <div className="fr-intro">
          <h3>Watch the AI capture the flag</h3>
          <p>This replays the real check against <b>{scan.target}</b>: every tool the AI ran, what it found, and the
            moment a vulnerability is confirmed by both an attack <i>and</i> the code. Nothing here is invented.</p>
          <button className="fr-btn fr-btn-lg" onClick={() => { setIdx(0); setPlaying(true) }}><Icon name="play" />Play</button>
        </div>
      )}

      {atCross && (
        <div className="fr-climax">
          <div className="fr-chain">
            <span><b>{stats.findings}</b> findings</span><Icon name="arrow" />
            <span><b>{stats.issues}</b> issues</span><Icon name="arrow" />
            <span className="fr-chain-key"><b className={'fr-conf ' + confColor}>{breached ? stats.confirmed : 'None'}</b> confirmed by both checks</span>
          </div>
          <div className="fr-climax-meta">
            <span><b>{stats.filtered}</b> {stats.filtered === 1 ? 'issue' : 'issues'} not confirmed, filtered out</span>
            <span>Took <b>{fmtSeconds(stats.seconds)}</b></span>
            <span className={'fr-level fr-c-' + fc.level}>{LEVELS[fc.level]?.name} · {LEVELS[fc.level]?.action}</span>
          </div>

          {report.vulns.length > 0 ? (
            <ul className="fr-loot">
              {report.vulns.map((v, i) => (
                <li key={i} className="fr-loot-item" style={{ animationDelay: (reduced ? 0 : 350 + i * 260) + 'ms' }}>
                  <div className="fr-loot-h"><Icon name="flag" /><b>{v.plain} <span className="tech-name">({v.name})</span></b></div>
                  <div className="fr-where">
                    <span className="fr-w fr-w-live"><em>seen while attacking</em><code>{v.endpoint}{v.http_param ? ` (${v.http_param})` : ''}</code></span>
                    <span className="fr-w-link" aria-label="matches"><Icon name="link" /></span>
                    <span className="fr-w fr-w-code"><em>found in the code</em><code>{v.file_path}{v.line_no ? `:${v.line_no}` : ''}</code></span>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="fr-none">Nothing was confirmed by both sides — a real result too. The tools raised
              {' '}{stats.issues} {stats.issues === 1 ? 'issue' : 'issues'}, but none could be proven from both the attack
              and the code{stats.filtered ? `, so all ${stats.filtered} ${stats.filtered === 1 ? 'was' : 'were'} filtered out` : ''}.</p>
          )}
        </div>
      )}

      {!running && b && (
        <div className="fr-controls">
          <div className="fr-nav">
            <button className="fr-btn ghost" onClick={() => { setPlaying(false); setIdx((i) => Math.max(-1, i - 1)) }} disabled={idx < 0}>Previous</button>
            <button className="fr-btn" onClick={() => { if (idx >= beats.length - 1) setIdx(-1); setPlaying((p) => !p) }}>
              <Icon name={playing ? 'pause' : 'play'} />{playing ? 'Pause' : idx >= beats.length - 1 ? 'Replay' : 'Play'}</button>
            <button className="fr-btn ghost" onClick={() => { setPlaying(false); setIdx((i) => Math.min(beats.length - 1, i + 1)) }} disabled={idx >= beats.length - 1}>Next</button>
          </div>
          <div className="fr-nav">
            <button className="fr-btn ghost" onClick={() => { setPlaying(false); setIdx(-1) }} aria-label="Back to the start"><Icon name="back" />Start</button>
            <button className="fr-btn ghost" onClick={() => setSpeed((s) => (s === 1 ? 2 : 1))} aria-label={`Playback speed ${speed} times`}>{speed}× speed</button>
          </div>
          <ol className="fr-track" aria-label="Jump to a step">
            {beats.map((x, i) => (
              <li key={i}>
                <button type="button" className={'fr-seg fr-seg-' + x.outcome + (x.kind === 'cross' ? ' fr-seg-cross' : '') + (i === idx ? ' on' : i < idx ? ' past' : '')}
                  onClick={() => { setPlaying(false); setIdx(i) }} aria-current={i === idx ? 'step' : undefined}
                  aria-label={`${x.kind === 'cross' ? 'Cross-check' : 'Step ' + (i + 1) + ': ' + x.name}`} title={x.kind === 'cross' ? 'Cross-check' : x.name} />
              </li>
            ))}
          </ol>
        </div>
      )}
    </div>
  )
}

// The drone SVG (from the Flagrunner art), mood-driven eyes.
function Drone({ mood, cheer }) {
  return (
    <svg className={'fr-drone' + (cheer ? ' cheer' : '')} data-mood={mood} viewBox="0 0 140 118" aria-hidden="true">
      <g className="fr-thrust"><path d="M54 92v9M70 94v13M86 92v9" /></g>
      <line className="fr-ant" x1="70" y1="28" x2="70" y2="13" /><circle className="fr-anttip" cx="70" cy="10" r="4" />
      <rect className="fr-hull" x="8" y="46" width="16" height="26" rx="5" />
      <rect className="fr-hull" x="116" y="46" width="16" height="26" rx="5" />
      <circle className="fr-emit" cx="124" cy="59" r="3.5" />
      <rect className="fr-hull" x="22" y="28" width="96" height="62" rx="22" />
      <rect className="fr-visor" x="33" y="41" width="74" height="32" rx="13" />
      <g className="fr-eyes">
        <g className="e-normal"><rect x="50" y="50" width="12" height="13" rx="4" /><rect x="78" y="50" width="12" height="13" rx="4" /></g>
        <g className="e-focus"><rect x="49" y="54" width="14" height="5" rx="2.5" /><rect x="77" y="54" width="14" height="5" rx="2.5" /></g>
        <g className="e-happy"><path className="st" d="M49 60q7-10 14 0M77 60q7-10 14 0" /></g>
        <g className="e-sad"><path className="st" d="M49 53l13 5M91 53l-13 5" /></g>
      </g>
    </svg>
  )
}

const LOCK = <svg viewBox="0 0 60 66"><path d="M30 4l22 12v24L30 62 8 40V16z" style={{ fill: 'var(--fr-accent-soft)', stroke: 'var(--fr-accent)', strokeWidth: 2.5, strokeLinejoin: 'round' }} /><path d="M22 30v-5a8 8 0 0 1 16 0v5" style={{ fill: 'none', stroke: 'var(--fr-accent)', strokeWidth: 3, strokeLinecap: 'round' }} /><rect x="18" y="29" width="24" height="17" rx="3" style={{ fill: 'var(--fr-accent)' }} /><circle cx="30" cy="37" r="2.6" style={{ fill: 'var(--fr-visor)' }} /></svg>
const CRACKS = (
  <svg className="fr-cracks" viewBox="0 0 100 100" preserveAspectRatio="none">
    <path className="c1" pathLength="100" d="M50 50 L40 36 L44 24 L33 10 L36 2" /><path className="c2" pathLength="100" d="M50 50 L64 44 L74 48 L88 36 L98 38" />
    <path className="c3" pathLength="100" d="M50 50 L56 64 L50 76 L58 88 L55 98" /><path className="c4" pathLength="100" d="M50 50 L36 58 L24 54 L12 66 L2 64" />
  </svg>
)
// The 3D vault cube (no combination lock, no shield — the real system has neither).
function Cube() {
  const faces = { front: LOCK, back: null, right: null, left: null, top: null, bottom: null }
  return (
    <>
      {Object.entries(faces).map(([n, deco]) => (
        <div key={n} className={'fr-face fr-f-' + n}>
          <div className="fr-panel-l" />
          {deco && <div className="fr-deco">{deco}</div>}
          {CRACKS}
        </div>
      ))}
    </>
  )
}
