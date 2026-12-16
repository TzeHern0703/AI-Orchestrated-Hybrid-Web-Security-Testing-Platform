import React, { useState } from 'react'
import Icon from './Icon.jsx'
import { COLS, ROWS, LEVELS } from '../forecast.js'
import { IMPACT_FIX } from '../report.js'

const LEVEL_ICON = { red: 'alert', amber: 'alert', yellow: 'alert', none: 'info', clear: 'shield', pending: 'clock' }
const CELL_WORD = { red: 'Red', amber: 'Amber', yellow: 'Yellow', none: 'Noted' }

// A warning level, always named in words; colour only reinforces it.
export function WarningBadge({ level, size = '' }) {
  const l = LEVELS[level] || LEVELS.none
  return (
    <span className={'warn warn-' + level + (size ? ' warn-' + size : '')}>
      <Icon name={LEVEL_ICON[level] || 'info'} />{l.name}
    </span>
  )
}

// What each warning means, for someone seeing the scale for the first time.
export function WarningKey() {
  return (
    <dl className="wkey" aria-label="What the warnings mean">
      {['red', 'amber', 'yellow', 'clear'].map((k) => (
        <div key={k}><dt><WarningBadge level={k} size="sm" /></dt><dd><b>{LEVELS[k].action}.</b> {LEVELS[k].blurb}</dd></div>
      ))}
    </dl>
  )
}

// The headline of every scan: the level, what to do, and the plain-language verdict.
export function WarningBanner({ level, headline, children, actions }) {
  const l = LEVELS[level] || LEVELS.none
  return (
    <section className={'banner-w banner-' + level} aria-label="Warning level">
      <div className="banner-level">
        <Icon name={LEVEL_ICON[level] || 'info'} />
        <span className="banner-name">{l.name}</span>
        <span className="banner-action">{l.action}</span>
      </div>
      <div className="banner-main">
        <p className="banner-head">{headline}</p>
        {children}
      </div>
      {actions && <div className="banner-actions">{actions}</div>}
    </section>
  )
}

// The signature: every result placed by how sure we are (columns) and how bad it is (rows).
export function ImpactMatrix({ fc, onOpen, byId }) {
  const [sel, setSel] = useState(null)
  if (!fc) return null
  const picked = sel && fc.cells[sel]
  return (
    <div className="matrix-wrap">
      <div className="matrix" role="group" aria-label="Impact matrix: how bad, by how sure">
        <span className="mx-axis-y" aria-hidden>How bad</span>
        <span className="mx-corner" aria-hidden />
        {COLS.map((c) => <span key={c.key} className="mx-colh" title={c.hint}>{c.label}</span>)}
        {ROWS.map((r) => (
          <React.Fragment key={r.key}>
            <span className="mx-rowh" title={r.hint}>{r.label}</span>
            {COLS.map((c) => {
              const id = r.key + ':' + c.key
              const cell = fc.cells[id]
              const n = cell.items.length
              const name = LEVELS[cell.level].name
              return (
                <button key={id} type="button" disabled={!n}
                  className={'mx-cell mx-' + cell.level + (n ? ' mx-has' : '') + (sel === id ? ' mx-sel' : '')}
                  aria-pressed={sel === id}
                  aria-label={`${r.label}, ${c.label.toLowerCase()}: ${n} ${n === 1 ? 'issue' : 'issues'}, ${name.toLowerCase()}`}
                  onClick={() => setSel(sel === id ? null : id)}>
                  <span className="mx-n">{n || 'none'}</span>
                  <span className="mx-l">{n ? CELL_WORD[cell.level] : ''}</span>
                </button>
              )
            })}
          </React.Fragment>
        ))}
        <span className="mx-axis-x" aria-hidden>How sure we are <Icon name="arrow" /></span>
      </div>
      {picked ? (
        <div className="mx-list">
          <div className="mx-list-h">
            <b>{ROWS.find((r) => r.key === picked.row).label} · {COLS.find((c) => c.key === picked.col).label.toLowerCase()}</b>
            <WarningBadge level={picked.level} size="sm" />
            <button className="icon-btn" onClick={() => setSel(null)} aria-label="Close this list"><Icon name="close" /></button>
          </div>
          <ul>
            {picked.items.map((c) => {
              const first = (c.finding_ids || []).map((id) => byId?.[id]).find(Boolean)
              return (
                <li key={c.id}>
                  <button type="button" className="mx-item" onClick={() => first && onOpen?.(first)} disabled={!first}>
                    <span className="mx-item-name">{IMPACT_FIX[c.type]
                      ? <>{IMPACT_FIX[c.type].plain} <span className="tech-name">({IMPACT_FIX[c.type].name})</span></>
                      : c.type.replace(/_/g, ' ')}</span>
                    <span className="mx-item-loc">{c.endpoint || (c.file_path ? c.file_path + (c.line_no ? ':' + c.line_no : '') : '')}</span>
                  </button>
                </li>
              )
            })}
          </ul>
        </div>
      ) : (
        <p className="mx-tip">{fc.total
          ? 'Select a square to list what landed there. The more to the right and the higher up, the more urgent.'
          : 'Nothing to place yet.'}</p>
      )}
    </div>
  )
}
