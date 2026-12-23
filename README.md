# AI-Orchestrated Hybrid Web Security Testing Platform

A final-year solo project. An **"AI commander"** drives off-the-shelf pentest tools to perform
**black-box** testing (attacking a running web app from outside) and **white-box** testing
(analysing its source code), then **correlates** the two sets of findings to confirm real,
exploitable vulnerabilities and cut false positives.

> **The black-box / white-box correlation engine is the main research contribution.**
> A finding is *confirmed* only when a runtime symptom (e.g. a SQLi on `GET /rest/products/search`)
> lines up with a matching source-code locator (e.g. `routes/search.ts:28`). That cross-check is
> what separates this from running a scanner and reading its report.

---

## ⚠️ Safety (non-negotiable)

**All testing runs ONLY inside the isolated Docker lab, against deliberately vulnerable practice
apps** (OWASP Juice Shop, VAmPI, breakable-flask, NodeGoat). **Never a real or third-party system.**

The lab is sealed by design:

- **Three Docker networks.** `edge` (the only one with internet) carries **the backend only**.
  `core` and `lab` are `internal: true`. The **worker and tool daemons send the attacks and have
  no internet egress at all** — so even a tool that tries to phone a third-party host cannot leave
  the lab.
- **Targets and tool daemons never get `ports:` or the `edge` network.** ZAP and the coverage
  container are infrastructure, not targets, and cannot themselves be scanned.
- **LLM egress goes through the backend only.** The AI orchestrator runs in the sealed worker and
  reaches the model through a backend proxy that forwards to **one fixed upstream** (host Ollama,
  or Groq for the cloud experiments). The API key lives **only on the backend**; the worker never
  holds it. Tool output is fed back to the model as **data, never instructions** (prompt-injection
  resistant), and the AI can only choose among existing tool wrappers — it cannot change the target
  or bypass the hard safety guards.

See the header of `docker-compose.yml` and the SAFETY section of `CLAUDE.md` for the full invariants.

---

## Architecture (short version)

- **Backend** — FastAPI (`POST /scans`, `GET /scans/{id}`, health, LLM proxy, pcap/wire, Hepu chat).
- **Worker** — Celery; runs the scan pipeline. In `fixed` mode a deterministic pipeline; in `ai`
  mode the orchestrator (a bounded function-calling loop over the tool wrappers).
- **Tools** — nuclei, ZAP, sqlmap, nmap, gobuster, hydra (black-box); semgrep, bandit (white-box).
- **Correlation engine** — joins black-box findings (runtime endpoint) to white-box findings
  (source `file:line`) via pluggable per-target *bridges* that map a source file to an endpoint.
- **Dashboard** — React/Vite. "Watch the attack" animation, plain-language security-forecast report,
  and the Cross-check (correlation) view.
- **Postgres / Redis** — storage and the Celery broker.
- **Packet-capture sidecars** — one tcpdump sidecar per target records the on-the-wire traffic.

Full file-by-file layout and design rationale: `CLAUDE.md`, `DESIGN.md`, `PRODUCT.md`.

---

## Quick start

**Prerequisites:** Docker Desktop (running) and `git`. No other local installs needed — every image
builds from the Dockerfiles in `docker-compose.yml`.

```sh
# 1. Clone
git clone https://github.com/TzeHern0703/AI-Orchestrated-Hybrid-Web-Security-Testing-Platform.git
cd AI-Orchestrated-Hybrid-Web-Security-Testing-Platform

# 2. Configure .env (the repo ships no .env — only a template; no secrets are committed)
cp .env.example .env
#    - fixed-mode scans need NO changes — the defaults just work.
#    - ai-mode scans need an LLM:
#        * local  : LLM_PROVIDER=ollama, and on the host run `ollama pull qwen2.5:7b`
#        * cloud  : LLM_PROVIDER=groq, set your own GROQ_API_KEY, and set a current
#                   GROQ_MODEL (e.g. openai/gpt-oss-120b)

# 3. Start the whole lab (first run builds images; this takes a while)
docker compose up -d --build

# 4. Create the database schema
docker compose exec backend alembic upgrade head

# 5. Verify + open
curl http://127.0.0.1:8000/health          # -> 200  (host port = BACKEND_PORT)
#    Dashboard: open http://127.0.0.1:5173  (FRONTEND_PORT)
```

> Ports bind to `127.0.0.1` only. Defaults are `BACKEND_PORT=8000` and `FRONTEND_PORT=5173`;
> change them in `.env` if they clash.

---

## Running a scan

Via the dashboard (http://127.0.0.1:5173 → pick an app → "Check this app"), or via the API:

```sh
# fixed (deterministic) mode
curl -X POST http://127.0.0.1:8000/scans \
  -H 'content-type: application/json' -d '{"target":"juiceshop"}'

# ai (orchestrated) mode — requires an LLM configured in .env
curl -X POST http://127.0.0.1:8000/scans \
  -H 'content-type: application/json' -d '{"target":"juiceshop","mode":"ai"}'

curl http://127.0.0.1:8000/scans/<scan_id>     # poll status / results
docker compose logs -f worker                   # live per-tool progress
```

Targets: `juiceshop`, `vampi`, `breakableflask`, `nodegoat`. A full Juice Shop scan takes
roughly 15 minutes (ZAP active scan dominates).

---

## Evaluation (the thesis numbers)

```sh
# Ground-truth recall / precision against an answer key
python eval/run_eval.py out.json juiceshop:fixed
python eval/score.py <result.json> eval/ground_truth/juiceshop.toml

# RQ3 — ai vs fixed, averaged over multiple runs
python eval/run_rq3.py eval/results/rq3.json juiceshop vampi breakableflask --runs 3 --modes fixed,ai
```

Answer keys live in `eval/ground_truth/`, frozen results in `eval/results/`.

---

## Tests

```sh
docker compose exec backend pytest -q      # backend unit tests
docker compose exec frontend npm test      # frontend (vitest)
```

---

## Teardown

```sh
docker compose stop      # stop containers (data is kept)
docker compose down      # remove containers (volumes, i.e. your scans, are still kept)
```
