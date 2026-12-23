// The legible report (Phase R): a plain-language, impact-first view built purely from a
// scan's EXISTING results (correlations + findings from GET /scans/{id}). No new scanning,
// no engine/correlation change — this is a presentation layer. `buildReport(scan)` turns the
// raw data into a verdict + one card per CONFIRMED vulnerability (impact / proof / where /
// fix), and counts the lower-priority findings screened out as not confirmed-exploitable.

// Classes the correlation engine never confirms (recon/discovery/informational + the
// `unclassified` fallback). Kept in sync with backend NON_CORRELATABLE_TYPES. A finding of
// one of these types is not a "screened-out false alarm", so it is left out of that count.
export const NON_CORRELATABLE = new Set(['open_port', 'content_discovery', 'technology', 'unclassified'])

const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }

// Plain-language mapping: vuln type -> human name, headline fragment, impact, fix.
// Maintainable: add a class here (and keep it in the backend taxonomy) to cover it.
const FALLBACK = {
  plain: 'Security problem', name: 'Security vulnerability', verdict: 'compromise the application',
  impact: 'An attacker could abuse this to compromise the application or the data it holds.',
  fix: 'Validate and sanitise all untrusted input, and follow secure-coding guidance for this class of issue.',
}

export const IMPACT_FIX = {
  sqli: {
    plain: 'Database break-in', name: 'SQL injection', verdict: 'steal the entire database',
    impact: 'An attacker can read, change or delete anything in the database — user accounts, passwords, orders — by sending crafted input to this endpoint. This often leads to full account takeover.',
    fix: 'Use parameterised queries (prepared statements) so user input is never mixed into SQL. Never build queries by string concatenation.',
  },
  xss: {
    plain: 'Script injection', name: 'Cross-site scripting (XSS)', verdict: "hijack a logged-in user's browser session",
    impact: "An attacker can run their own JavaScript in another user's browser — stealing their session, acting as them, or defacing the page.",
    fix: 'Escape and encode all user-supplied data on output, and apply a strict Content-Security-Policy.',
  },
  command_injection: {
    plain: 'Running server commands', name: 'OS command injection', verdict: 'run their own commands on the server',
    impact: 'An attacker can execute operating-system commands on the server — a direct foothold for installing malware or ransomware and taking over the host.',
    fix: 'Never pass user input to a shell. Use safe, parameterised APIs and a strict allow-list for any external command.',
  },
  rce: {
    plain: 'Running code on the server', name: 'Remote code execution', verdict: 'run arbitrary code on the server',
    impact: 'An attacker can execute arbitrary code on the server, giving them full control of the application and potentially the whole host.',
    fix: 'Never evaluate or deserialise untrusted input. Remove dynamic code-execution sinks (eval, exec, unsafe deserialisation).',
  },
  ssti: {
    plain: 'Template trick', name: 'Server-side template injection', verdict: 'run code on the server through the template engine',
    impact: 'An attacker can inject template syntax that the server executes, which often escalates to full remote code execution.',
    fix: 'Never place user input into templates as code. Use logic-less templates and pass data only as bound variables.',
  },
  path_traversal: {
    plain: 'Reading hidden server files', name: 'Path traversal', verdict: 'read sensitive files from the server',
    impact: 'An attacker can escape the intended directory and read arbitrary files on the server — configuration, credentials, source code.',
    fix: "Resolve and validate every file path against a fixed base directory; reject paths containing '..' or absolute paths.",
  },
  file_inclusion: {
    plain: 'Loading outside files', name: 'File inclusion', verdict: 'load attacker-controlled files on the server',
    impact: 'An attacker can make the server include local or remote files, leaking data or executing code.',
    fix: 'Never build file paths or includes from user input; use a fixed allow-list of permitted resources.',
  },
  ssrf: {
    plain: 'Server tricked into fetching', name: 'Server-side request forgery (SSRF)', verdict: 'make the server attack internal systems',
    impact: "An attacker can make the server send requests to internal or cloud-metadata services it shouldn't reach, exposing internal systems and secrets.",
    fix: 'Validate and allow-list outbound destinations; block requests to internal and metadata addresses.',
  },
  xxe: {
    plain: 'XML file trick', name: 'XML external entity (XXE)', verdict: 'read server files and reach internal systems',
    impact: 'An attacker can use crafted XML to read files on the server or make it contact internal systems.',
    fix: 'Disable external-entity and DTD processing in the XML parser.',
  },
  xpath_injection: {
    plain: 'XML lookup trick', name: 'XPath injection', verdict: 'bypass checks or read XML data stores',
    impact: "An attacker can manipulate XPath queries to read data they shouldn't, or to bypass authentication.",
    fix: 'Use parameterised XPath queries and validate input.',
  },
  crlf_injection: {
    plain: 'Tampered web responses', name: 'CRLF / HTTP response splitting', verdict: 'tamper with HTTP responses and headers',
    impact: 'An attacker can inject headers or split the HTTP response, enabling cache poisoning or redirecting users.',
    fix: 'Strip carriage-return and line-feed characters from any user input used in headers.',
  },
  open_redirect: {
    plain: 'Unsafe redirect', name: 'Open redirect', verdict: 'redirect your users to a malicious site',
    impact: 'An attacker can craft a link on your trusted domain that silently sends victims to a phishing or malware site.',
    fix: 'Only redirect to a fixed allow-list of URLs; never redirect to a raw user-supplied address.',
  },
  csrf: {
    plain: 'Forged requests', name: 'Cross-site request forgery (CSRF)', verdict: 'perform actions as a logged-in user',
    impact: "An attacker can trick a logged-in user's browser into performing actions — changing data, making purchases — without their consent.",
    fix: 'Use anti-CSRF tokens and SameSite cookies on all state-changing requests.',
  },
  cors_misconfig: {
    plain: 'Over-open sharing settings', name: 'CORS misconfiguration', verdict: 'read user data from other sites',
    impact: 'An overly permissive cross-origin policy lets attacker-controlled sites read authenticated responses, leaking user data.',
    fix: 'Restrict Access-Control-Allow-Origin to a specific trusted allow-list; never reflect arbitrary origins together with credentials.',
  },
  default_credentials: {
    plain: 'Factory-default password', name: 'Default credentials', verdict: 'log in with a well-known default password',
    impact: 'An account still uses a shipped or default password, so anyone who knows it can log in and take control.',
    fix: 'Remove or change all default accounts, and force a strong password on first use.',
  },
  weak_credentials: {
    plain: 'Weak password', name: 'Weak credentials', verdict: 'take over an account by guessing its password',
    impact: "An account's password is weak enough to be guessed or brute-forced, letting an attacker log in as that user (here, an administrator).",
    fix: 'Enforce strong passwords, rate-limit and lock out repeated login attempts, and add multi-factor authentication.',
  },
  auth_bypass: {
    plain: 'Getting in without logging in', name: 'Authentication bypass', verdict: 'reach protected areas without logging in',
    impact: 'An attacker can reach protected functionality without valid credentials.',
    fix: 'Enforce authentication and authorisation checks on every protected route, server-side.',
  },
  directory_listing: {
    plain: 'Folder contents exposed', name: 'Directory listing', verdict: 'browse server files and folders',
    impact: 'The server lists directory contents, exposing files that were never meant to be discoverable.',
    fix: 'Disable directory listing on the web server.',
  },
  missing_security_header: {
    plain: 'Missing browser protection', name: 'Missing security header', verdict: "weaken the app's browser-side protections",
    impact: 'Missing hardening headers make other attacks (clickjacking, XSS, protocol downgrade) easier to pull off.',
    fix: 'Add the standard security headers: CSP, HSTS, X-Content-Type-Options and X-Frame-Options.',
  },
  info_disclosure: {
    plain: 'Leaky details', name: 'Information disclosure', verdict: 'collect sensitive details about the system',
    impact: 'The app leaks internal details — versions, paths, stack traces, config — that help an attacker plan a deeper attack.',
    fix: 'Remove verbose errors and internal metadata from responses; serve generic error pages.',
  },
  misconfiguration: {
    plain: 'Unsafe setting', name: 'Security misconfiguration', verdict: 'exploit an insecure setting',
    impact: 'An insecure configuration exposes functionality or data that should be locked down.',
    fix: 'Harden the configuration to secure defaults and remove anything not needed in production.',
  },
  exposed_panel: {
    plain: 'Admin page exposed', name: 'Exposed admin panel', verdict: 'reach an administrative interface',
    impact: 'An administrative or management interface is reachable from outside, giving attackers a high-value target to break into.',
    fix: 'Restrict management interfaces to trusted networks and require strong authentication.',
  },
}

export function vulnInfo(type) {
  return IMPACT_FIX[type] || FALLBACK
}

function joinFragments(frags) {
  if (frags.length <= 1) return frags[0] || ''
  if (frags.length === 2) return frags[0] + ' and ' + frags[1]
  return frags.slice(0, -1).join(', ') + ' and ' + frags[frags.length - 1]
}

// The concrete proof: the strongest runtime finding behind a confirmed vuln (a live exploit
// beats a detector). Its evidence is the "we actually did it" text — the sqlmap-extracted
// value, the executed command, the cracked credential.
function pickProof(name, bbFindings) {
  if (!bbFindings.length) return null
  const best = [...bbFindings].sort((a, b) =>
    (Number(b.tool === 'sqlmap') - Number(a.tool === 'sqlmap')) || ((b.confidence || 0) - (a.confidence || 0)))[0]
  const proven = best.tool === 'sqlmap' || (best.confidence || 0) >= 0.9
  return {
    tool: best.tool,
    exploit_proven: proven,
    label: `${name} ${proven ? 'proven by a live exploit' : 'detected at runtime'} (${best.tool})`,
    detail: (best.evidence || '').trim() || '(no captured detail)',
  }
}

// Build the plain-language report from a scan's existing data. Pure: no I/O, no mutation.
export function buildReport(scan) {
  if (!scan) return null
  const findings = scan.findings || []
  const correlations = scan.correlations || []
  const byId = Object.fromEntries(findings.map((f) => [f.id, f]))
  const confirmedCorr = correlations.filter((c) => c.status === 'confirmed')

  const vulns = confirmedCorr.map((c) => {
    const linked = (c.finding_ids || []).map((id) => byId[id]).filter(Boolean)
    const bbs = linked.filter((f) => f.source === 'blackbox')
    const info = vulnInfo(c.type)
    const proof = pickProof(info.name, bbs)
    const sevRank = linked.reduce((m, f) => Math.max(m, SEV_RANK[f.severity] ?? 0), 0)
    const severity = Object.keys(SEV_RANK).find((k) => SEV_RANK[k] === sevRank) || 'info'
    const exploit = proof ? proof.exploit_proven : false
    return {
      type: c.type, name: info.name, plain: info.plain || info.name, severity, confidence: c.confidence,
      endpoint: c.endpoint, http_param: c.http_param, file_path: c.file_path, line_no: c.line_no,
      impact: info.impact, fix: info.fix, verdict: info.verdict, proof, exploit_proven: exploit,
      trust: exploit
        ? 'Confirmed by a live exploit and matching source code — not a guess.'
        : 'Confirmed by a runtime detection and matching source code — not a guess.',
      tools: [...new Set(linked.map((f) => f.tool))].sort(),
      finding_ids: c.finding_ids || [],
    }
  }).sort((a, b) =>
    (Number(b.exploit_proven) - Number(a.exploit_proven)) ||
    ((SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0)) ||
    ((b.confidence || 0) - (a.confidence || 0)))

  // Screened out: correlatable findings (real vuln classes) a tool reported but that did NOT
  // become a confirmed, exploitable vulnerability — the false-alarm reduction, as a benefit.
  const confirmedIds = new Set(confirmedCorr.flatMap((c) => c.finding_ids || []))
  const correlatable = (f) => !NON_CORRELATABLE.has(f.type) &&
    (f.source === 'whitebox' || (f.source === 'blackbox' && !!f.endpoint))
  const screened_out = findings.filter((f) => correlatable(f) && !confirmedIds.has(f.id)).length

  const high = findings.filter((f) => f.severity === 'high' || f.severity === 'critical').length
  const started = scan.started_at ? new Date(scan.started_at).getTime() : null
  const finished = scan.finished_at ? new Date(scan.finished_at).getTime() : null
  const scan_seconds = started && finished ? Math.round((finished - started) / 1000) : null

  const running = scan.status === 'queued' || scan.status === 'running'
  let verdict_level
  let headline
  if (running) {
    verdict_level = 'pending'
    headline = 'Scan in progress — the verdict is ready once every tool has run and correlation finishes.'
  } else if (vulns.length) {
    verdict_level = 'action_required'
    const frags = []
    vulns.forEach((v) => { if (!frags.includes(v.verdict)) frags.push(v.verdict) })
    const n = vulns.length
    headline = `${n} confirmed, exploitable ${n === 1 ? 'vulnerability' : 'vulnerabilities'} — `
      + `an attacker could ${joinFragments(frags.slice(0, 3))}. Fix before deploying.`
  } else {
    verdict_level = 'clear'
    headline = screened_out
      ? `No confirmed, exploitable vulnerabilities. ${screened_out} lower-priority `
        + `finding${screened_out !== 1 ? 's were' : ' was'} screened out as not confirmed-exploitable.`
      : 'No confirmed, exploitable vulnerabilities were found.'
  }

  return {
    target: scan.target, status: scan.status, complete: !running,
    verdict_level, headline,
    confirmed_count: vulns.length, screened_out,
    total_findings: findings.length, high_severity: high, scan_seconds,
    vulns,
  }
}
