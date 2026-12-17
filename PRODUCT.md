# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **Primary moment: the final-year demo and viva.** The student author runs and explains scans live in front of a supervisor and examiners. They must see the research contribution on screen without a lecture.
- **Daily use: the author themselves**, launching scans against the sealed lab, watching progress, and digging into findings, traffic and AI decisions while developing and evaluating the system.
- **Non-technical viewers (added 2026-12-16):** examiners, managers or anyone watching who doesn't know security terms. The default views must answer, without jargon: is this app safe, what's wrong, how bad is it, what should be done. Technical detail stays available, one click away.

## Product Purpose

An "AI commander" drives off-the-shelf pentest tools to run black-box testing (attacking a running web app) and white-box testing (analysing its source), then correlates the two sets of findings to confirm real, exploitable vulnerabilities and cut false positives. The dashboard is the read/trigger window onto that pipeline.

Success: after one look at a finished scan, a viewer understands that **correlation cuts noise**: many raw tool hits collapse into a few confirmed vulnerabilities, each one linking a runtime endpoint to the source line behind it.

## Positioning

The black-box ↔ white-box correlation engine is the contribution. A runtime finding (e.g. sqli on `GET /rest/products/search`, param `q`, proven by sqlmap) is joined to the white-box source finding (`routes/search.ts:23`, Semgrep) through a pluggable file→endpoint bridge, yielding `confirmed` / `blackbox_only` / `whitebox_only` with explainable, rule-based confidence. Ordinary scanners report raw hits; this one shows which hits are corroborated from both sides.

## Operating Context

- Runs locally: React/Vite dashboard at `127.0.0.1:5173`, FastAPI backend, Celery worker, Docker lab. Everything is loopback-only; the lab has no internet egress.
- Targets are deliberately vulnerable practice apps only: OWASP Juice Shop, VAmPI, NodeGoat (held-out).
- A full scan takes roughly 12-20 minutes; the detail page polls while running.
- Two scan modes: `fixed` pipeline and `ai` (local LLM chooses tools, with rule-based fallback and a decision log).
- Demo setting: likely a laptop on a projector or a shared screen, viewed from a distance.

## Capabilities and Constraints

Must keep (confirmed): every current feature and tab: scans list and new-scan form (target + mode); scan detail with KPIs and tabs Overview · Live console · Correlation · Traffic · Findings · Methodology; pipeline flow, severity and type charts, FP-reduction view, correlation graph (runtime endpoint ↔ source file), correlation buckets with confidence and rationale, AI decision log, per-tool outcomes, bridge comparison, findings table with evidence drawer (evidence + raw output), captured traffic summary and pcap download, Hepu slide-in chat (read-only explainer, plain-text answers), Light / Dark / Auto appearance switch. Add-ons are welcome. Added 2026-12-16: friendly target cards (each lab app with a plain description, its tech, the kinds of flaws it is known to have, and its latest result).

Constraints: the dashboard is read/trigger only over the existing API; it adds no engine, tool, orchestrator or correlation behaviour. React 18 + Vite + react-router, no UI framework. Light frontend tests (vitest) must keep passing.

Terminology: finding, correlation, confirmed / blackbox_only / whitebox_only, bridge, endpoint (`METHOD /path`), locator, tool run, decision log, Hepu.

## Brand Commitments

- Name in UI: SecPlat.
- The author dislikes "AI-looking" UI: no glassmorphism, neon-on-black, or bracketed sci-fi/hacker styling. The design language should come from the subject's own world, not from a generic security-tool costume.
- Exception, chosen by the author (2026-12-17): the **"Flagrunner" game look** (dark, neon drone-and-vault) is allowed as the **scan "watch" experience**, overriding the no-hacker-styling rule there. It appears in two places: the standalone **Demo** page (`frontend/public/flag-capture.html`, scripted sample, labelled "not a real scan result") and the **"Watch the attack"** tab (`components/FlagRun.jsx`), which is now the **default view of a finished check** and is driven entirely by that check's real record (no invented score/rank/lock/shield). The Security forecast report (verdict, impact matrix, fixes) remains, one click away, on the **Details** tab. The rest of the dashboard keeps the Security forecast design system.

## Evidence on Hand

- Real scan results from the lab (Juice Shop: ~106 findings → 2 confirmed sqli + 4 whitebox_only; VAmPI: confirmed sqli linking ZAP + Semgrep + Bandit; NodeGoat held-out: 0 confirmed, documented honestly).
- Raw eval output: `eval/results/2026-11-26_nodegoat_heldout_frozen.json`.
- No logo, testimonials, or external users. Do not invent any.

## Product Principles

1. Show the correlation, don't describe it: the confirmed link between runtime and source is the hero of every scan.
2. Transparency over polish: every number traces back to a tool, a command, a packet, or a rationale.
3. Honest results: zero confirmed is a valid, shown outcome; never dress up weak results.
4. Safe by construction: the UI never suggests it can reach beyond the sealed lab.

## Accessibility & Inclusion

Must read from a distance on a projector: strong contrast, large key numbers, status never conveyed by colour alone.
