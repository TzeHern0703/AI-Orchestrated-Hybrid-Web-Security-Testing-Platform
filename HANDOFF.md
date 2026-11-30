# Handoff: where the project stands (2026-11-30)

For whoever picks this up next: me on another PC, or a fresh Claude session. Read
`CLAUDE.md` first for the full design and safety rules; this file is only the current state.

## 1. How to run it

1. Start **Docker Desktop** and **Ollama** (both must be running).
   - On the lab PC, Docker Desktop is installed under
     `C:\Users\th.pee\AppData\Local\Programs\DockerDesktop`; start it from the Start menu.
2. `docker compose up -d --build`. Every service has `restart: unless-stopped`, so after the
   first time it comes back on its own when Docker starts.
3. First time on a new PC only: `docker compose exec backend alembic upgrade head`, then
   `ollama pull qwen2.5:7b` (AI commander) and `ollama pull qwen2.5:3b-instruct` (Hepu).
4. Dashboard: http://127.0.0.1:5173 . API: http://127.0.0.1:8000 by default.
   **On the lab PC the API is on 8001** (`.env` sets `BACKEND_PORT=8001` because another
   app, the user's live RAG app, owns 8000; never send scans or requests to it).
5. Checks: `docker compose exec backend pytest -q` (201 pass),
   `docker compose exec frontend npm test` (7 pass), `python -m unittest eval/test_score.py` (6 pass).

## 2. What is done

Everything through Phase 8c in `CLAUDE.md` "Status": 8 tools, correlation engine with 3
bridges, AI commander, sealed lab, packet capture, Hepu chat, dashboard (tabs, dark mode),
3 targets (Juice Shop, VAmPI, held-out NodeGoat).

**Current work: Phase 7a, ground-truth evaluation** (`eval/`):
- `eval/ground_truth/vampi.toml` (9 documented vulns) and `nodegoat.toml` (16 + 1 derived),
  every entry with file:line evidence from the pinned source.
- `eval/score.py` scores scans against a key: `python eval/score.py eval/ground_truth/nodegoat.toml <scan_id> ...`
- Results so far in `eval/results/` (NodeGoat held-out run, first scores).

## 3. Not committed yet (only on the lab PC)

`git status` shows these as changed/new; they are NOT on GitHub until committed and pushed:
`CLAUDE.md`, `docker-compose.yml` (restart policies), `eval/ground_truth/`, `eval/score.py`,
`eval/test_score.py`, `eval/results/2026-11-30_scores_*.json`, and this file.
Pushing from the lab PC works only over SSH (git's HTTPS is blocked by a Windows policy
there); the repo is already configured for it.

## 4. Next steps, in order

1. **Juice Shop answer key** (`eval/ground_truth/juiceshop.toml`): from its
   `data/static/challenges.yml` + source at v17.1.1, server-side vulns with an endpoint only.
2. **Decisions waiting for the user** (each changes the engine/rules, so it is POST-HOC and
   must be reported as such):
   - stop correlating the fallback type `unclassified` (causes a false confirmation on VAmPI);
   - generalise the Express bridge (route files other than server.ts, `handler.method` style)
     and the `eval` Semgrep rule (missed `eval(req.body.x)`);
   - add a `nosqli` type and maybe a `hardcoded_secret` type.
3. Re-run NodeGoat after the fixes (before/after), then a **fresh held-out app** (DVNA suggested).
4. Fair AI vs fixed comparison: require a reason for every AI decision, 3 runs per mode per app.
5. Write-up, including "threats to validity".

## 5. Things to remember

- Safety is non-negotiable: lab targets only, never a real or third-party site, never the
  user's live RAG app (a sealed clone was used once and has been removed).
- The user will redo the dashboard design themselves after the evaluation. Don't restyle it.
- The user's related-work notes were not found on the lab PC (maybe on their home PC or in
  their proposal document).
- Evaluation scan IDs: NodeGoat fixed `58fefe6b-…`, ai `d12f1b7c-…`; VAmPI fixed `50bf3bc9-…`,
  ai `8cd34f77-…` (full IDs in `eval/results/`). They live in the lab PC's database only.
- Gotchas: Git Bash rewrites `/opt/...` and `/tmp/...` paths (use `MSYS_NO_PATHCONV=1`);
  uvicorn's reload can miss NEW files (`docker compose restart backend`).
