# Handoff: where the project stands (2026-12-02)

For whoever picks this up next: me on another PC, or a fresh Claude session. Read
`CLAUDE.md` first for the full design and safety rules; this file is only the current state.

## 1. How to run it

1. Start **Docker Desktop** and **Ollama** (both must be running).
   - On the lab PC, Docker Desktop is installed under
     `C:\Users\th.pee\AppData\Local\Programs\DockerDesktop`; start it from the Start menu.
2. `docker compose up -d --build`. Every service has `restart: unless-stopped`, so after the
   first time it comes back on its own when Docker starts.
   - **The worker is a SEPARATE image from the backend** (`secplat-worker` vs `secplat-backend`,
     same `./backend` build context). After changing anything the worker bakes in — Semgrep/Bandit
     sources, a new target's `/opt/sources/...` — rebuild BOTH (`docker compose build backend worker`)
     or the worker fails with "mapped source directory does not exist".
3. First time on a new PC only: `docker compose exec backend alembic upgrade head`, then
   `ollama pull qwen2.5:7b` (AI commander) and `ollama pull qwen2.5:3b-instruct` (Hepu).
4. Dashboard: http://127.0.0.1:5173 . API: http://127.0.0.1:8000 by default.
   **On the lab PC the API is on 8001** (`.env` sets `BACKEND_PORT=8001` because another
   app, the user's live RAG app, owns 8000; never send scans or requests to it).
5. Checks: `docker compose exec backend pytest -q` (green; now includes
   `test_bridge_flask_route.py`), `docker compose exec frontend npm test` (7 pass),
   `python -m unittest eval/test_score.py` (6 pass).

## 2. What is done

Everything through **Phase 8d** in `CLAUDE.md` "Status": 8 tools (nmap, gobuster, nuclei, zap,
hydra, semgrep, bandit, sqlmap), the black-box↔white-box correlation engine with **4 bridges**
(express_static, coverage, flask_openapi, flask_decorator), the AI commander + rule-based
fallback, the sealed 3-network lab, packet capture + Hepu chat, and the dashboard (tabs, dark
mode). **4 targets:** Juice Shop, VAmPI, held-out NodeGoat, and held-out Breakable Flask.

**Current work: Phase 7a, ground-truth evaluation** (`eval/`) — all committed and pushed:
- Answer keys done for all four apps: `eval/ground_truth/{vampi,nodegoat,juiceshop,breakableflask}.toml`,
  every entry with file:line evidence from the pinned source.
  - juiceshop: 46 + 1 derived, one entry per ROOT CAUSE so all 107 challenges map to an entry
    or an `[excluded]` reason; 10 Danger-Zone paths marked `runtime_enabled=false` (Docker's
    `safetyMode:auto` disables them) and the scorer's "reachable" excludes those.
  - breakableflask: 8 + 1 derived (the fresh held-out app; see below).
- `eval/score.py` scores a scan against a key:
  `python eval/score.py eval/ground_truth/<app>.toml <scan_id>`. Metrics: recall at
  all / in-scope / reachable, plus confirmed-correlation precision vs raw high-severity black-box.
- Results in `eval/results/` (5 files): the NodeGoat frozen held-out run + first scores for all
  four apps.

### Headline results (the thesis evidence so far)

- **RQ1 (correlation cuts false alarms):** on Juice Shop and Breakable Flask, confirmed
  correlations are high-precision while raw high-severity black-box is noisy — e.g. breakableflask
  **confirmed precision 2/2 (100%) vs raw high-sev black-box 5/10 (50%)**; Juice Shop confirmed
  precision 2/2.
- **RQ2 (generalises to unseen apps):** the key result. **NodeGoat, frozen** (code + rules
  untouched, only config added) got **0 confirmed** — honest over-fitting exposed by the held-out
  test. **Breakable Flask**, a fresh held-out app, got **2 confirmed** (`sqli` + `command_injection`)
  **once the 4th bridge (FlaskRouteBridge) was added** — i.e. the bridge was the missing adapter,
  the engine was unchanged.
- **RQ3 (AI vs fixed): NOT yet answerable.** The local 7B LLM **reproducibly times out** (2/2
  ai runs on breakableflask → rule-based fallback completed them), so no ai run is a valid
  LLM-driven comparison. This needs the **cloud LLM** (user will supply) + repeated runs.
- **Known engine bug, now well-evidenced:** the fallback type `unclassified` causes **false
  confirmations** (two `unclassified` findings join on the shared fallback type). Seen on VAmPI
  and in **both** breakableflask fallback runs — 3 witnesses. The fix ("stop correlating
  `unclassified`") is pending the user's OK (it's a post-hoc engine change).

### Breakable Flask held-out target (Phase 8d)

`stephenbradshaw/breakableflask` (MIT, pinned commit `553e8b2f`): a single-file Flask app with a
classic tool-detectable SQLi (+ command injection, eval RCE, XXE, SSTI, JWT bypass, pickle,
padding oracle). Sealed like every target (`lab` only, no `ports:`, + `sniffer-breakableflask`),
source baked at `/opt/sources/breakableflask`. New **`FlaskRouteBridge`** (`flask_decorator`)
parses `@app.route(...)` decorators with `ast` — the 4th bridge behind the unchanged engine. A
single-file app maps `main.py` → all endpoints (file granularity, over-maps), but the type+endpoint
join keeps per-type confirmation correct.

## 3. Git state

On branch **`eval/ground-truth`**, up to date with `origin/eval/ground-truth` (pushed). The eval
work is three commits: `e898eda` (scorer + first keys), `c18d3d8` (restart policies), `ab9756e`
(Breakable Flask + FlaskRouteBridge). Pushing from the lab PC works only over **SSH** (git's HTTPS
is blocked by a Windows policy there); the repo is already configured for it.

- **Uncommitted:** a stray whitespace diff in `backend/tests/test_zap.py` (and this file). Review
  before committing — the test_zap.py change was not deliberate.
- **Not yet merged to `main`.** Decide whether to open a PR / merge `eval/ground-truth` once the
  post-hoc fixes are settled.

## 4. Next steps, in order

1. **Decisions waiting for the user** — each changes the engine/rules, so it is POST-HOC and must
   be reported as such in the write-up:
   - stop correlating the fallback type `unclassified` (false confirmation; now 3 witnesses);
   - generalise the Express bridge (route files other than `server.ts`, `handler.method` style)
     and the `eval` Semgrep rule (missed `eval(req.body.x)` on NodeGoat);
   - add a `nosqli` type and maybe a `hardcoded_secret` type.
2. **Cloud LLM provider** behind the same `LLMClient` (Phase 5b) — the local 7B is not viable for
   the orchestrator on this CPU-only host.
3. **Fair AI vs fixed comparison** once the cloud LLM is in: require a reason for every AI decision,
   3 runs per mode per app.
4. If the post-hoc fixes are applied, re-run NodeGoat (before/after) to show the fix recovers it.
5. Write-up, including "threats to validity".

## 5. Things to remember

- Safety is non-negotiable: lab targets only, never a real or third-party site, never the
  user's live RAG app (a sealed clone was used once and has been removed).
- The user will redo the dashboard design themselves after the evaluation. Don't restyle it.
- Engine/rule fixes found by evaluation are POST-HOC — get the user's OK and report them as such.
- The user's related-work notes were not found on the lab PC (maybe on their home PC or in
  their proposal document).
- Evaluation scan IDs live in the lab PC's database only; the full IDs are recorded in each
  `eval/results/*.json`.
- Gotchas: Git Bash rewrites `/opt/...` and `/tmp/...` paths (use `MSYS_NO_PATHCONV=1`);
  uvicorn's reload can miss NEW files (`docker compose restart backend`); the worker image is
  separate from the backend (§1.2).
