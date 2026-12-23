import React, { useState } from 'react'
import Icon from './Icon.jsx'
import { WarningBadge } from './Forecast.jsx'
import { levelOf } from '../forecast.js'

// The plain-language problem list (Phase R, restyled for the forecast). Renders buildReport(scan):
// one card per CONFIRMED problem with impact / proof / where / fix. The warning banner above
// the tabs carries the verdict. Technical detail stays available but secondary (collapsible
// per card + the technical tabs). Printable via the banner's Print button + @media print.

export default function ReportView({ report, running, onOpenFinding, byId, notConfirmed = 0 }) {
  if (!report) {
    return <p className="muted">{running ? 'The problem list is ready once the check finishes.' : 'Loading…'}</p>
  }
  if (running) {
    return (
      <section className="panel"><div className="panel-b">
        <p className="empty-report"><Icon name="clock" /><span>The check is still running. Confirmed problems appear here once every step has
          run and both sides have been cross-checked. Meanwhile, “Step by step” shows what is happening.</span></p>
      </div></section>
    )
  }
  return (
    <div className="report">
      {notConfirmed > 0 && report.confirmed_count > 0 && (
        <p className="report-benefit">
          <Icon name="shield" /><span>Cross-checking the attacks against the code set aside{' '}
          <b>{notConfirmed}</b> lower-priority issue{notConfirmed !== 1 ? 's' : ''} that
          could not be confirmed, so you can focus on the{' '}
          <b>{report.confirmed_count}</b> that matter.</span>
        </p>
      )}

      {report.vulns.length > 0 ? (
        <div className="vulns">
          {report.vulns.map((vuln, i) => (
            <VulnCard key={i} id={'vuln-' + i} vuln={vuln} onOpenFinding={onOpenFinding} byId={byId} />
          ))}
        </div>
      ) : (
        <section className="panel"><div className="panel-b">
          <p className="empty-report">
            <Icon name="shield" />
            <span>No problem was confirmed by both an attack on the running app <i>and</i> the code.
              {notConfirmed > 0 && ` ${notConfirmed} lower-priority issue${notConfirmed !== 1 ? 's were' : ' was'} reviewed and set aside.`}
              {' '}This does not prove the app is safe, only that the automated checks confirmed nothing they can test.</span>
          </p>
        </div></section>
      )}
    </div>
  )
}

const SEV_WORD = { critical: 'Critical', high: 'Serious', medium: 'Moderate', low: 'Minor', info: 'Minor' }

function VulnCard({ id, vuln, onOpenFinding, byId }) {
  const [open, setOpen] = useState(false)
  const linked = (vuln.finding_ids || []).map((fid) => byId?.[fid]).filter(Boolean)
  return (
    <article className="vuln" id={id}>
      <header className="vuln-h">
        <WarningBadge level={levelOf('confirmed', vuln.severity)} size="sm" />
        <h3>{vuln.plain || vuln.name} <span className="tech-name">{vuln.plain && vuln.plain !== vuln.name ? '(' + vuln.name + ')' : ''}</span></h3>
        <span className="vuln-sev">{SEV_WORD[vuln.severity] || vuln.severity} · both checks agree</span>
      </header>
      <div className="vuln-b">
        <div className="vuln-field">
          <h4>What an attacker can do</h4>
          <p className="impact">{vuln.impact}</p>
        </div>

        {vuln.proof && (
          <div className="vuln-field">
            <h4>Proof {vuln.proof.exploit_proven
              ? <span className="proof-tag proof-live"><Icon name="bolt" /> proven by a real attack</span>
              : <span className="proof-tag">spotted while attacking</span>}</h4>
            <p className="muted small proof-label">{vuln.proof.label}</p>
            <pre className="proof-detail">{vuln.proof.detail}</pre>
          </div>
        )}

        <div className="vuln-field">
          <h4>Where: the two pieces of evidence</h4>
          <div className="where">
            <div className="where-side where-live">
              <span className="where-k">Seen while attacking</span>
              {vuln.endpoint
                ? <code>{vuln.endpoint}{vuln.http_param ? ` (${vuln.http_param})` : ''}</code>
                : <span className="muted">no page recorded</span>}
            </div>
            <span className="where-link" aria-label="matches"><Icon name="link" /></span>
            <div className="where-side where-code">
              <span className="where-k">Found in the code</span>
              {vuln.file_path
                ? <code>{vuln.file_path}{vuln.line_no ? `:${vuln.line_no}` : ''}</code>
                : <span className="muted">no file recorded</span>}
            </div>
          </div>
        </div>

        <div className="vuln-field">
          <h4>How to fix</h4>
          <p className="fix">{vuln.fix}</p>
        </div>

        <p className="trust"><Icon name="shield" /> {vuln.trust}</p>

        <details className="tech" onToggle={(e) => setOpen(e.target.open)}>
          <summary>Technical detail{open ? '' : ' — confidence, contributing tools, evidence'}</summary>
          <div className="tech-b">
            <p className="muted small">Confidence {Number(vuln.confidence).toFixed(2)} · contributing tools: {vuln.tools.join(', ')}</p>
            {linked.length > 0 && (
              <ul className="grouped">
                {linked.map((f) => (
                  <li key={f.id} className={onOpenFinding ? 'clickable' : ''}
                    onClick={onOpenFinding ? () => onOpenFinding(f) : undefined}>
                    <span className={'src src-' + f.source}>{f.source}</span>
                    <span className="gtool">{f.tool}</span>
                    <span className="gloc">{f.evidence ? 'view evidence & raw output' : f.type}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </details>
      </div>
    </article>
  )
}
