// The lab's practice apps, described for someone who has never heard of them. Facts come
// from each app's own documentation and from the answer keys in eval/ground_truth/
// (`known` = entries in that key). GET /targets only returns names, so the descriptions
// live here; an unknown target still renders with its raw name.

export const TARGETS = {
  juiceshop: {
    name: 'OWASP Juice Shop',
    short: 'Juice Shop',
    what: 'A pretend online shop that sells fruit juice.',
    why: 'Built by OWASP with dozens of security holes on purpose, so testers can practise finding them.',
    tech: 'Website · Node.js / TypeScript',
    flaws: ['Database break-ins', 'Script injection', 'Weak passwords', 'Leaky error pages', 'Broken access rules'],
    known: 47,
  },
  vampi: {
    name: 'VAmPI',
    short: 'VAmPI',
    what: 'A small online service that other apps talk to (an API) for user accounts and books.',
    why: 'Deliberately vulnerable, to practise testing APIs rather than websites.',
    tech: 'API · Python / Flask',
    flaws: ['Database break-ins', 'Users can make themselves admin', 'Revealing who has an account','No login rate limit'],
    known: 9,
  },
  nodegoat: {
    name: 'OWASP NodeGoat',
    short: 'NodeGoat',
    what: 'A pretend retirement-savings website where staff manage their benefits.',
    why: 'Kept back as a surprise test: the platform was never tuned on it, to check it works on new apps.',
    tech: 'Website · Node.js / Express + MongoDB',
    flaws: ['Code injection', 'Script injection', 'Unsafe redirects', 'Database tricks', 'Weak sessions'],
    known: 17,
    heldOut: true,
  },
  breakableflask: {
    name: 'Breakable Flask',
    short: 'Breakable Flask',
    what: 'A tiny one-file website with a product list, a greeting page and a login.',
    why: 'Another surprise test app, with classic textbook flaws a scanner should catch.',
    tech: 'Website · Python / Flask',
    flaws: ['Database break-ins', 'Running server commands', 'Template tricks', 'Script injection'],
    known: 9,
    heldOut: true,
  },
}

export function targetInfo(key) {
  return TARGETS[key] || { name: key, short: key, what: 'A practice app in the sealed lab.', why: '', tech: 'Lab target', flaws: [], known: null }
}

export const MODES = {
  fixed: { name: 'Standard checklist', desc: 'Runs every check in a set order.' },
  ai: { name: 'AI commander', desc: 'An AI decides which check to run next, and explains why.' },
}

// Plain names for each tool step, with the real tool name kept beside it for transparency.
export const STEP_NAMES = {
  nmap: 'Find open doors',
  gobuster: 'Look for hidden pages',
  nuclei: 'Check known weaknesses',
  zap: 'Attack the website',
  hydra: 'Try common passwords',
  semgrep: 'Read the code',
  bandit: 'Read the Python code',
  sqlmap: 'Prove the database attack',
  correlation: 'Cross-check both sides',
}
export const stepName = (tool) => STEP_NAMES[tool] || tool
