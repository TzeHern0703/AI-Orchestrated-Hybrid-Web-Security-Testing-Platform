import React, { useState } from 'react'
import Icon from './Icon.jsx'

// The legible report (Phase R): a plain-language, impact-first view. It renders the object
// from buildReport(scan) — a verdict, then one card per CONFIRMED vulnerability with impact /
// proof / where / fix. Full technical detail stays available but secondary (collapsible per
// card + the other tabs). Printable: the Print button + @media print give a clean handout.

const VERDICT = {
  action_required: { cls: 'verdict-bad', icon: 'alert', kicker: 'Action required' },
  clear: { cls: 'verdict-ok', icon: 'shield', kicker: 'No confirmed vulnerabilities' },
  pending: { cls: 'verdict-pending', icon: 'clock', kicker: 'Scan in progress' },
}

function fmtDuration(seconds) {
  if (seconds == null) return '—'
  if (seconds < 60) return seconds + 's'
  const m = Math.floor(seconds / 60)
  const s = seconds % 60
  return s ? `${m}m ${s}s` : `${m}m`
}

export default function ReportView({ report, running, onOpenFinding, byId }) {
  if (!report) {
    return <p className="muted">{running ? 'The report is generated once the scan finishes.' : 'Loading the report…'}</p>
  }
  const v = VERDICT[report.verdict_level] || VERDICT.clear
  return (
    <div className="report">
      <section className={'verdict ' + v.cls}>
        <div className="verdict-icon" aria-hidden><Icon name={v.icon} /></div>
        <div className="verdict-main">
          <div className="verdict-kicker">{v.kicker}</div>
          <p className="verdict-head">{report.headline}</p>
          <dl className="report-stats">
            <div><dt>Confirmed &amp; exploitable</dt><dd>{report.confirmed_count}</dd></div>
            <div><dt>Screened out as not exploitable</dt><dd>{report.screened_out}</dd></div>
            <div><dt>Findings reviewed</dt><dd>{report.total_findings}</dd></div>
            <div><dt>Scan time</dt><dd>{fmtDuration(report.scan_seconds)}</dd></div>
          </dl>
        </div>
        <button className="btn btn-ghost print-btn" onClick={() => window.print()}>
          <Icon name="download" /> Print / Save as PDF
        </button>
      </section>

      {report.screened_out > 0 && report.confirmed_count > 0 && (
        <p className="report-benefit">
          <Icon name="shield" /> Cross-checking runtime attacks against the source code screened out{' '}
          <b>{report.screened_out}</b> lower-priority finding{report.screened_out !== 1 ? 's' : ''} that
          could not be confirmed exploitable — so you can focus on the{' '}
          <b>{report.confirmed_count}</b> that matter.
        </p>
      )}

      {report.vulns.length > 0 ? (
        <div className="vulns">
          {report.vulns.map((vuln, i) => (
            <VulnCard key={i} vuln={vuln} onOpenFinding={onOpenFinding} byId={byId} />
          ))}
        </div>
      ) : !running && (
        <section className="sheet"><div className="sec-b">
          <p className="empty-report">
            <Icon name="shield" />
            <span>No vulnerability was confirmed by both a live attack <i>and</i> the source code.
              {report.screened_out > 0 && ` ${report.screened_out} lower-priority finding${report.screened_out !== 1 ? 's were' : ' was'} reviewed and set aside.`}
              {' '}This does not prove the app is safe — only that the automated tools confirmed nothing exploitable in scope.</span>
          </p>
        </div></section>
      )}
    </div>
  )
}

function VulnCard({ vuln, onOpenFinding, byId }) {
  const [open, setOpen] = useState(false)
  const linked = (vuln.finding_ids || []).map((id) => byId?.[id]).filter(Boolean)
  return (
    <article className="vuln">
      <header className="vuln-h">
        <span className={'sev sev-' + vuln.severity}>{vuln.severity}</span>
        <h3>{vuln.name}</h3>
        <span className="flag flag-confirmed"><Icon name="flag" />confirmed</span>
      </header>
      <div className="vuln-b">
        <div className="vuln-field">
          <h4>What an attacker can do</h4>
          <p className="impact">{vuln.impact}</p>
        </div>

        {vuln.proof && (
          <div className="vuln-field">
            <h4>Proof {vuln.proof.exploit_proven
              ? <span className="proof-tag proof-live"><Icon name="bolt" /> live exploit</span>
              : <span className="proof-tag">runtime detection</span>}</h4>
            <p className="muted small proof-label">{vuln.proof.label}</p>
            <pre className="proof-detail">{vuln.proof.detail}</pre>
          </div>
        )}

        <div className="vuln-field">
          <h4>Where</h4>
          <div className="where">
            {vuln.endpoint && (
              <span className="where-side"><span className="src src-blackbox">runtime</span>
                <code>{vuln.endpoint}{vuln.http_param ? ` (${vuln.http_param})` : ''}</code></span>
            )}
            {vuln.endpoint && vuln.file_path && <span className="where-arrow" aria-hidden>→</span>}
            {vuln.file_path && (
              <span className="where-side"><span className="src src-whitebox">source</span>
                <code>{vuln.file_path}{vuln.line_no ? `:${vuln.line_no}` : ''}</code></span>
            )}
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
