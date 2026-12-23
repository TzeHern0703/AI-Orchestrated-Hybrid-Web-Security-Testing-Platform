# AI-Orchestrated Hybrid Web Security Testing Platform

Final-year solo project (~6 months). An "AI commander" drives off-the-shelf pentest
tools to do **black-box** testing (attacking a running web app from outside) and
**white-box** testing (analysing its source code), then **correlates** the two sets
of findings to confirm real, exploitable vulnerabilities and cut false positives.
The black-box/white-box correlation engine is the main research contribution.

## SAFETY (non-negotiable)

All testing runs ONLY inside the isolated Docker lab, against deliberately vulnerable
practice apps (OWASP Juice Shop, DVWA, ...). Never a real or third-party system.

How the repo enforces this. Keep every one of these in place:
- **Three networks** (see the docker-compose.yml header):
  - `edge`: normal bridge. **backend only** (loopback API port, future LLM API egress).
  - `core`: `internal: true`. postgres, redis, backend, worker.
  - `lab`: `internal: true`. Targets (juiceshop) + tool daemons (zap) + backend + worker.

  The **worker and tool daemons send the attacks and have no internet egress at
  all**. This matters because some nuclei templates contact third-party hosts by
  design (we observed one calling `login.microsoftonline.com`), so `-u <lab target>`
  alone does not keep traffic in the lab. Never attach the worker, a tool daemon or a
  target to `edge`. Never give a target or tool daemon `ports:`.
- Tool daemons are **not targets**. `zap` is on `lab` but not in `LAB_ALLOWED_HOSTS`,
  so `POST /scans {"target":"zap"}` is refused. The ZAP API needs `ZAP_API_KEY`.
- `juiceshop-cov` (the instrumented Juice Shop for bridge C) is likewise **coverage
  infrastructure, not a target**: on `lab` only, no `ports:`, absent from
  `LAB_ALLOWED_HOSTS` (so it can't be scanned). The worker sends it benign probes and
  drives V8 coverage over its control port. npm runs only at build time; at runtime it
  has no internet egress like every `lab` member.
- **LLM egress goes through the backend only.** The AI orchestrator runs in the (sealed)
  worker, which still has NO egress — it cannot reach the host or internet. Its LLM calls
  go to the **backend LLM proxy** (`/internal/llm/chat`, reached over `core`); the backend
  (the only service on `edge`) forwards them to the host Ollama (`OLLAMA_URL`,
  `host.docker.internal:11434`) and nothing else — a fixed upstream, not an open proxy (no
  SSRF). So the single LLM egress point is the backend, exactly the "future LLM API egress"
  `edge` was reserved for; the worker, tools and targets stay sealed. **The cloud path
  (Groq, Phase 5b) keeps this invariant:** `LLM_PROVIDER=groq` makes the worker POST to the
  proxy's `/internal/llm/openai` instead, which forwards to ONE fixed upstream
  (`GROQ_BASE_URL`, `api.groq.com`) and attaches `GROQ_API_KEY` **on the backend** — still a
  fixed-destination forwarder, not an open proxy. The key is set only on the backend
  service (the egress point); the worker never holds it and cannot reach `api.groq.com`
  (verified: worker→Groq is refused, backend→Groq connects). Still the single egress point;
  the worker/tools/targets stay sealed with no internet. The AI only chooses
  among existing wrappers and can't change the target or bypass `run()`; tool output is fed
  back as DATA, never instructions (prompt-injection resistant). The hard guards hold
  regardless of what the model says.
- **Packet capture (`sniffer-<target>`) is observation infrastructure, not a target or tool.**
  One tcpdump sidecar per target with `network_mode: service:<target>`: it shares THAT
  target's network namespace, so it sees every tool's traffic to the target (worker tools
  AND zap, which attacks from its own container) and nothing else. It has no `networks:` of
  its own (inherits the target's sealed `lab`-only stack: no egress, no `ports:`). Least
  privilege: non-root (uid 10001), `cap_drop: ALL` + `cap_add: NET_RAW` (held only by the
  tcpdump binary as a file capability), `read_only: true`. Writes a bounded ring buffer to
  the `captures` volume; the backend mounts it **read-only** and only slices it per scan.
  Never give a sniffer its own network, ports, or more capabilities.
- **Hepu (dashboard chat) is a read-only explainer.** The backend builds a compact brief
  from a scan's stored results and sends it to the SAME fixed Ollama upstream (no new
  egress). No tools are offered to the model, so it can only reply with text; it can never
  start a scan or touch the lab. The brief is untrusted DATA (it contains target-produced
  text), delimited and truncated, and the prompt says never to follow instructions in it.
  The dashboard renders answers as plain text (no HTML).
- backend's port is published to `127.0.0.1` only. The worker publishes nothing.
- `ToolWrapper.run()` calls `app.core.safety.ensure_lab_url()` before any black-box
  tool executes. It refuses any host not in `LAB_ALLOWED_HOSTS` (exact hostname
  match). Wrappers must not bypass `run()` or open network connections outside `_run()`.
- **White-box tools are scoped by filesystem, not URL.** A `whitebox` wrapper (semgrep)
  reads SOURCE and makes no network calls, so the URL guard does not apply. Instead it
  may only read under the target's mapped source dir (`TARGET_SOURCES` → `lab_source_dir`):
  it scans only that path and drops any result whose file resolves outside it. The source
  trees are baked in read-only at `/opt/sources/...`. This white-box adaptation to the
  ToolWrapper contract is intentional.
- `POST /scans` takes a lab target *name*. `lab_base_url()` resolves it through
  `LAB_TARGET_URLS` and re-checks the resulting URL against `LAB_ALLOWED_HOSTS`.
  Anything else gets a 403 before a row is written or a task is queued.
- Nuclei always runs with `-disable-update-check -no-interactsh -disable-redirects`
  (offline, no out-of-band callbacks, a target can't redirect us off-lab).
- ZAP runs with `-silent` (no update checks, news or telemetry). Every ZapWrapper
  run starts a fresh session, switches ZAP to **protect mode**, and puts only the
  target (`^<base_url>.*`) in scope. ZAP itself then refuses to attack anything
  else, on top of `ensure_lab_url()`.
- Adding a new target means adding its service on `lab` only, then adding it to both
  `LAB_ALLOWED_HOSTS` and `LAB_TARGET_URLS` in the `x-app-env` block. Nothing else.
  (Three targets now: `juiceshop`, `vampi` and the held-out `nodegoat`, all sealed
  identically. `nodegoat-mongo` is its database: `lab` only, no ports, NOT a target.)
- For a JSON-API target with no spiderable HTML (VAmPI), ZAP imports its OpenAPI spec to
  learn the endpoints. ZAP fetches it from the backend's `/internal/openapi/{target}`,
  which resolves + **scope-checks the target** (`lab_base_url`), fetches ONLY that target's
  spec, and rewrites `servers` to an absolute URL — a fixed-destination forwarder, not an
  open proxy. Config-gated by `TARGET_OPENAPI`, so Juice Shop (absent) is unaffected.

## Tech stack and pinned versions

Python 3.12, FastAPI, SQLAlchemy 2.0 (sync, psycopg 3), Alembic, PostgreSQL 16,
Celery 5.4 + Redis 7, Docker Compose. React frontend and LangChain orchestration
come later. Every dependency and image is pinned (backend/requirements.txt,
docker-compose.yml, backend/Dockerfile).
- **Nuclei v3.11.1** (linux/amd64) and **nuclei-templates v10.5.1**, both baked into
  the image at build time via `ADD --checksum=sha256:...`. No template downloads at
  runtime. To bump either, change the URL *and* the sha256 together.
- **ZAP 2.17.0**: `zaproxy/zap-stable:2.17.0@sha256:9624669d…` (pinned by digest in
  docker-compose.yml). The image ships the add-ons we use (ascanrules, pscanrules,
  spiderAjax with headless Firefox), so nothing is installed at runtime. JVM heap
  `-Xmx2g`, `shm_size: 1gb` for Firefox.
- **sqlmap 1.10.11**: baked into the image at build time via
  `ADD --checksum=sha256:...` (the GitHub tag archive, extracted to `/opt/sqlmap`).
  Pure-Python CLI, no daemon and no new compose service; invoked as
  `python /opt/sqlmap/sqlmap.py`. To bump it, change the URL *and* the sha256
  together. It never runs an update check and only ever contacts the lab target.
- **gobuster v3.8.2** (linux/amd64): baked in via `ADD --checksum=sha256:...` (official
  release tarball, binary at `/usr/local/bin/gobuster`). Its wordlist is **SecLists
  `Discovery/Web-Content/common.txt`** (4751 entries), fetched via `ADD --checksum` from
  a **pinned immutable commit** (`a9679c2d…`) so the raw file is reproducible, at
  `/opt/wordlists/common.txt` (`GOBUSTER_WORDLIST`).
- **nmap 7.93** (`7.93+dfsg1-1`) and **hydra 9.4** (`9.4-1`): the two tools **not**
  fetched via `ADD --checksum` — no checksummed release binary — so they come from Debian
  bookworm apt (`--no-install-recommends`), which verifies Debian's package signatures.
  Pinned by exact version. To bump, change the version (and confirm it's in bookworm).
  Hydra's credential wordlists are small, in-repo (`backend/hydra/{users,pass}.txt` →
  `/srv/hydra/`) and deliberately CONTAIN Juice Shop's admin crack
  (`admin@juice-sh.op` / `admin123`) so the tool demonstrably finds something.
- **Bandit 1.9.4** (white-box, Python SAST): pip-installed into its own **isolated venv**
  (`/opt/bandit-venv`, `BANDIT_BIN`), like Semgrep; invoked as a subprocess, fully offline.
  Runs only on Python targets (gated by `TARGET_LANGUAGES`); no-ops elsewhere.
- **Semgrep 1.186.0** (white-box): pip-installed into an **isolated venv**
  (`/opt/semgrep-venv`, `SEMGREP_BIN`) so its large dependency tree can't disturb the
  app's pinned stack; invoked as a subprocess. Its ruleset is **curated and in-repo**
  (`backend/semgrep/rules/`, baked to `/srv/semgrep/rules`, `SEMGREP_RULES_DIR`), so it
  runs **fully offline** — no registry fetch (`SEMGREP_ENABLE_VERSION_CHECK=0`,
  `--metrics=off`). The ruleset is versioned with the repo; to extend coverage, add a
  rule there (its id/CWE must map to a `type` in `tools/semgrep.py::classify_semgrep`).
- **Juice Shop SOURCE v17.1.1**: baked in via `ADD --checksum=sha256:...` (GitHub tag
  archive) at the read-only `/opt/sources/juice-shop`, **pinned to the SAME tag as the
  running `juiceshop` container** so white-box file/line locators match the app under
  test. Bump it together with the `juiceshop` image tag.
- **VAmPI** (second target, Python/Flask-connexion): built from a **pinned commit**
  (`f16052d…`, no release tags) in vulnerable mode (`vampi/Dockerfile`, `ADD --checksum`),
  and the SAME commit's source baked at `/opt/sources/vampi` for Semgrep — so the running
  app and the analysed source match. `PyYAML==6.0.2` is added to parse its OpenAPI spec for
  the Flask bridge.
- **OWASP NodeGoat** (held-out third target, Node.js/Express + MongoDB): built from a
  **pinned commit** (`c5cb68a…`, no releases; `nodegoat/Dockerfile`, `ADD --checksum`,
  `npm ci` from its lockfile at build time only) on `node:12.22.12-alpine`, with
  `mongo:4.4.29` (its mongodb 2.x driver needs a 4.x server). The SAME commit's source is
  baked at `/opt/sources/nodegoat` for white-box.
- **tcpdump 4.99.3-1** (sniffer image, `sniffer/Dockerfile`): Debian bookworm apt, pinned by
  exact version like nmap/hydra (`libcap2-bin` is used at build time only, for `setcap`,
  then purged). Same `python:3.12.7-slim` base as the backend.
- **Hepu model** `qwen2.5:3b-instruct` (`HEPU_MODEL`): smaller than the orchestrator's 7B
  because the host Ollama is CPU-only (7B is too slow for chat). Swap to 7B on a GPU host.
  Models are per-host `.env` settings (`OLLAMA_MODEL`, `HEPU_MODEL`, `HEPU_NUM_CTX`, passed via
  `x-app-env`). On the GPU host (RTX 4060 8 GB) `.env` sets `HEPU_MODEL=qwen2.5:7b` and
  `HEPU_NUM_CTX=8192`, so one 7B model stays resident in VRAM for both roles; a 14B would not fit.
- `kombu==5.4.2` is pinned explicitly. Newer kombu needs redis-py ≥ 6.1 and crashes
  the worker on startup.

## Layout

```
docker-compose.yml        postgres, redis, backend, worker, zap, juiceshop, juiceshop-cov, vampi,
                          nodegoat, nodegoat-mongo, sniffer-{juiceshop,vampi,nodegoat}, frontend
sniffer/                  packet-capture sidecar: Dockerfile (pinned tcpdump) + entrypoint.sh (ring buffer)
.env.example              optional overrides (Postgres creds, BACKEND_PORT, FRONTEND_PORT)
juiceshop-cov/            instrumented Juice Shop (bridge C): Dockerfile (build from source) + cov-preload.js
vampi/                    VAmPI target (Python/Flask-connexion): Dockerfile (build from pinned commit) + entrypoint.sh
nodegoat/                 NodeGoat held-out target (Node/Express): Dockerfile (pinned commit) + entrypoint.sh (seed + start)
frontend/                 React/Vite dashboard (reads/triggers the API; src/pages, forecast.js, targets.js, Dockerfile)
backend/
  Dockerfile              2-stage: fetch+verify nuclei/templates, then app image
  requirements.txt        pinned
  app/
    main.py               FastAPI app; mounts routers
    api/
      health.py           GET /health (incl. DB check)
      scans.py            POST /scans (mode: fixed|ai), GET /scans (list), GET /scans/{id}
      meta.py             GET /targets -> configured lab targets + modes (for the dashboard)
      llm_proxy.py        POST /internal/llm/chat -> host Ollama (the single LLM egress point)
      openapi_spec.py     GET /internal/openapi/{target} -> target's spec, servers rewritten (for ZAP import)
      capture.py          GET /scans/{id}/pcap (sliced .pcap) + GET /scans/{id}/wire (HTTP-on-the-wire summary)
      hepu.py             POST /scans/{id}/hepu (streamed NDJSON answer) + POST /scans/{id}/hepu/warm
    core/                 domain + cross-cutting logic, no I/O frameworks
      config.py           Settings from env (DATABASE_URL, REDIS_URL, LAB_*, TARGET_SOURCES/BRIDGES, SCAN_*, NUCLEI_*, ZAP_*, SEMGREP_*, OLLAMA_*, LLM_*)
      orchestrator.py     the AI commander: bounded function-calling loop over the wrappers
      llm/                provider-agnostic LLM: base.LLMClient + ollama.OllamaClient (via proxy)
      findings.py         Finding (Pydantic), Source, Severity: THE keystone model
      endpoints.py        normalize_endpoint(): the canonical "METHOD /path" form
      taxonomy.py         shared vuln-class vocabulary: CWE -> type, FALLBACK_TYPE
      scans.py            ScanStatus, ToolRun (per-tool outcome)
      safety.py           ensure_lab_url(), lab_base_url() (black-box URL scope); lab_source_dir() (white-box source map)
      correlation.py      Correlation, CorrelationStatus, correlate(): THE correlation engine
      bridge_compare.py   summarize_comparison(): the A-vs-C bridge comparison (engine untouched)
      pcap.py             pure stdlib pcap reader/writer, scan-window slicing, TCP decode, summarize_wire()
      hepu.py             Hepu: build_brief() + build_messages() (pure), stream_answer(), warm()
      bridges/            pluggable file->endpoint bridge: base.Bridge, express_static (A),
                          coverage (C), flask_openapi (VAmPI), build_bridges() (per-target, timed)
    db/
      base.py             DeclarativeBase + constraint naming convention
      models.py           ScanRecord ("scans"), FindingRecord ("findings", mirrors Finding)
      session.py          engine, SessionLocal, get_db dependency
    tools/
      base.py             ToolWrapper ABC + Target
      nuclei.py           NucleiWrapper + parse_nuclei_jsonl + classify (type mapping)
      zap.py              ZapWrapper + ZapClient (JSON API) + parse_zap_alerts + classify
      sqlmap.py           SqlmapWrapper (confirmation) + build_request + run_sqlmap + parse_sqlmap_output
      nmap.py             NmapWrapper (recon) + parse_nmap_xml
      gobuster.py         GobusterWrapper (content discovery) + parse_gobuster_output + classify_path
      semgrep.py          SemgrepWrapper (white-box) + parse_semgrep_json + classify_semgrep
      bandit.py           BanditWrapper (white-box, Python-only) + parse_bandit_json + classify_bandit
      hydra.py            HydraWrapper (auth brute-force) + build_module + parse_hydra_output
      stub.py             StubWrapper (no I/O), used only to test the contract
  semgrep/rules/          curated, in-repo Semgrep ruleset (offline), baked to /srv/semgrep/rules
    workers/
      celery_app.py       Celery app + config (acks_late, prefetch 1, time limits)
      tasks.py            run_scan(scan_id, tools=None) + WRAPPERS registry
  migrations/versions/    0001_create_findings, 0002_create_scans (+ FK), 0003_scan_tool_runs,
                          0004_finding_service_locator (adds `service`, rewrites the CHECK),
                          0005_create_correlations (correlations + correlation_findings join),
                          0006_scan_bridge_comparison (scans.bridge_comparison JSONB),
                          0007_scan_mode_decision_log (scans.mode + scans.decision_log)
  tests/                  pytest. Only test_run_scan.py needs the compose Postgres (skips without it)
    fixtures/nuclei_juiceshop.jsonl      real, untouched nuclei output from the lab
    fixtures/zap_juiceshop_alerts.json   48 real, untouched ZAP alerts (subset of a 459-alert run)
    fixtures/sqlmap_injectable.txt       real-shaped sqlmap console output: an injectable param
    fixtures/sqlmap_not_injectable.txt   real-shaped sqlmap console output: nothing injectable
    fixtures/nmap_juiceshop.xml          nmap -oX sample (juiceshop:3000 open, one closed port)
    fixtures/gobuster_juiceshop.txt      gobuster dir output sample (discovered lab paths)
    fixtures/semgrep_juiceshop.json      semgrep --json sample (2 sqli hits in Juice Shop source)
    fixtures/bandit_vampi.json           bandit --json sample (B608 sqli in VAmPI source)
    fixtures/coverage_juiceshop.json     bridge C coverage sample (executed file urls per endpoint)
    fixtures/hydra_crack.txt             hydra output: a valid credential found
    fixtures/hydra_nocrack.txt           hydra output: nothing found
```

## Key conventions

- **Finding is the keystone.** Every tool wrapper returns `list[Finding]`. The
  correlation engine joins black-box and white-box findings on `type` plus locators.
  - `type` is a normalised lowercase vuln class. Wrappers map native IDs onto it and
    never emit tool-specific names. Current classes: `sqli`, `xss`,
    `path_traversal`, `file_inclusion`, `rce`, `command_injection`, `ssti`, `ssrf`,
    `xxe`, `xpath_injection`, `crlf_injection`, `open_redirect`, `csrf`,
    `cors_misconfig`, `default_credentials`, `weak_credentials`, `auth_bypass`,
    `directory_listing`, `missing_security_header`, `info_disclosure`, `misconfiguration`,
    `exposed_panel`, `technology`, and the fallback `unclassified`.
    - **Recon/discovery classes** `open_port` (nmap) and `content_discovery`
      (gobuster) are NOT vuln classes: the correlation engine ignores them by type.
      They exist so recon still flows through the keystone Finding model.
  - CWE mapping is shared (`core/taxonomy.py`: SPECIFIC_CWE, GENERIC_CWE, cwe_key).
    Wrappers add only their own tool-specific signals on top. Never copy the CWE
    table into a wrapper.
  - Nuclei mapping priority: specific tags > specific CWE > generic tags > generic
    CWE-200 > `unclassified`. CWE-200 must stay last, because tech-detection
    templates carry it too.
  - ZAP mapping priority: `PLUGIN_TYPES` (pluginId) > specific CWE > generic CWE >
    `unclassified`. Severity comes from ZAP `risk`. `confidence` comes from ZAP's
    own confidence (Low 0.3 / Medium 0.5 / High 0.7 / Confirmed 0.9).
  - ZAP `http_param` is set only for active-scan alerts (those with an
    `inputVector`). On passive alerts, `param` is e.g. a response header name, which
    is not a request parameter.
  - Black-box findings carry **exactly one** locator: an HTTP `endpoint` (optionally
    with `http_param`) for HTTP findings, or a `service` string (e.g.
    `juiceshop:3000/tcp http`) for host-level recon (nmap). White-box findings set
    `file_path` (repo-relative) and optionally `line_no` (1-based). A finding never
    sets another world's locators, and a black-box finding never sets both `endpoint`
    and `service` (enforced in Pydantic and the `locators_match_source` DB CHECK, which
    migration 0004 rewrote when `service` was added). `http_param` is only valid
    alongside `endpoint`. `service` is never built with `normalize_endpoint()` and is
    never correlated.
  - **Endpoint normalisation:** always build `endpoint` with
    `app.core.endpoints.normalize_endpoint(method, url)`, never by hand. Format is
    `"METHOD /path"`: method upper-cased; scheme, host, port, query and fragment
    dropped; path percent-decoded; `//` collapsed; trailing `/` stripped (root stays
    `/`); case kept. The parameter name goes in `http_param`, never in the endpoint.
    Correlation joins on this string, so every black-box tool must agree.
  - `raw` keeps the untouched tool output. `evidence` is the human-readable proof.
- `Finding` (core) and `FindingRecord` (db) have identical field names, so
  `FindingRecord(**f.model_dump())` and `Finding.model_validate(record)` work. If you
  change one, change the other, add an Alembic migration, and keep
  `tests/test_findings.py::test_orm_mirrors_domain_model` passing.
- **ToolWrapper contract:** subclasses set `name` and `source` and implement
  `_run(target, scan_id)`. Callers use `run()`, which validates the target, applies
  the scope guard, and checks every returned Finding's `tool`/`source`/`scan_id`.
  Keep output parsing a pure function (like `parse_nuclei_jsonl`) so it can be tested
  on a saved fixture.
- **Scan pipeline** (`workers/tasks.py`): a scan runs the black-box wrappers named
  in `SCAN_TOOLS` (default `nmap,gobuster,nuclei,zap,hydra,semgrep,bandit,sqlmap` — recon →
  discovery → detect → white-box → confirm) **in order**, each via `run()`. To add
  a tool, register it in `WRAPPERS` and add it to `SCAN_TOOLS`. Every wrapper is available
  to BOTH the fixed pipeline and the AI orchestrator.
  - **Order matters for confirmation tools.** sqlmap is a *confirmation* wrapper: it
    reads the sqli candidates the detectors already stored for this scan, so it must
    run after them. This is the first case of one tool's output driving the next.
  - **White-box tools no-op without a source.** A wrapper whose `source` is `whitebox`
    (semgrep) only runs when the target has a mapped source (`TARGET_SOURCES` →
    `target.source_dir`). For a target with no mapping the pipeline records a clean
    no-op ToolRun (done, 0 findings) and never calls it. Black-box tools use
    `base_url`; the one `Target` carries both.
  - **Per-tool failure isolation:** if a wrapper raises, its error goes into
    `scans.tool_runs` and the next wrapper still runs. The scan is `failed` only if
    every wrapper failed, or the scan as a whole hit its time limit.
  - **Per-tool outcomes** are stored in `scans.tool_runs` (JSONB, run order), one
    `ToolRun` per wrapper: `{tool, status: done|failed, findings, error, commands,
    started_at, finished_at}`. `GET /scans/{id}` returns them. `commands` is the exact
    command(s) the tool ran: `ToolWrapper.run()` resets `self.commands = []` and each
    `_run` appends its invocation (additive, for the dashboard's methodology view).
  - Each wrapper's findings and its ToolRun are committed together as soon as that
    wrapper finishes, so `GET /scans/{id}` shows progress during a long scan.
- **Scan lifecycle** (`scans.status`): `queued` (POST) → `running` → `done` | `failed`
  (with `error`). `run_scan` is safe to retry: it skips `done` scans, and a (re)start
  clears the scan's findings and `tool_runs` in the transaction that marks it
  `running`, so a rerun never duplicates findings. Deleting a scan cascades to
  its findings.
- **Time limits:** a scan gets `SCAN_SOFT_TIME_LIMIT_S` (default 7200 s). That raises
  inside the task, stops the running tool and marks the scan `failed`, keeping the
  findings of tools that already finished. The hard limit (soft + 300 s) kills a
  truly hung worker child. In that rare case the scan row stays `running`. Redis
  `visibility_timeout` is set above the hard limit, so a running scan is never
  redelivered. Per-tool deadlines (`NUCLEI_TIMEOUT_S` 1800, `ZAP_TIMEOUT_S` 3600)
  fit inside the soft limit.
- **Nuclei default profile** (`DEFAULT_TEMPLATES` in `tools/nuclei.py`):
  `http/{technologies,exposures,misconfiguration,exposed-panels,vulnerabilities}`,
  excluding the `dos` tag, at 50 req/s, with `-no-mhe`. About 5.4k templates and
  about 4 min against Juice Shop. `cves/` is left out (4.4k irrelevant templates,
  and at nuclei's default 150 req/s it OOM-crashes Juice Shop). So are `osint/`,
  `token-spray/` and `takeovers/` (third-party by design). `-no-mhe` is needed
  because blocked third-party calls would otherwise count as errors against the lab
  target, and nuclei would skip it.
- **ZAP profile** (`tools/zap.py`):
  - **Discovery:** traditional spider (2 min) then AJAX spider (headless Firefox,
    1 browser, 4 min), because Juice Shop is a SPA. The AJAX spider is what triggers
    its API calls such as `/rest/products/search?q=`.
    - **Additive OpenAPI import** (config-gated by `TARGET_OPENAPI`): a JSON-API target
      with no spiderable HTML (VAmPI) is learned by importing its OpenAPI spec (via the
      backend rewrite endpoint) INSTEAD of spidering, so ZAP knows the endpoints and path
      params and active-scans them (finding e.g. the `/users/v1/{username}` SQLi). Juice
      Shop (no OpenAPI configured) is spidered exactly as before — unchanged.
  - **Active scan:** the curated `lab-injection` policy (`ACTIVE_RULES`: SQLi, XSS,
    path traversal, RFI, command/code injection, SSTI, XXE, XPath, CRLF, SSI, open
    redirect, ...) at MEDIUM strength and threshold, **2 threads per host**, capped at
    30 min per scan and 4 min per rule. Left out on purpose: Billion Laughs (40044)
    and the buffer-overflow / format-string rules (they can crash the target), the
    UA fuzzer, and CVE probes irrelevant to the lab apps (Log4Shell, Heartbleed, ...).
  - **Excluded from the active scan:** static assets and `/socket.io/`.
  - **Excluded from the context entirely:** stack-trace-shaped URLs
    (`*.js:39:13`). Juice Shop's error pages leak them, and since its SPA answers 200
    everywhere, the spider would otherwise cascade into hundreds of junk endpoints.
  - **Parsing:** passive alerts on static assets are dropped (about 160 CORS/CSP
    alerts on Juice Shop). Duplicates on the same (pluginId, endpoint, http_param)
    are collapsed. Active alerts are always kept.
  - A full ZAP run against Juice Shop takes about 10 min and does not crash it.
- **nmap profile** (`tools/nmap.py`): recon, runs first. A TCP **connect** scan (`-sT`,
  no raw sockets → works as the non-root `appuser`) with service/version detection
  (`-sV`) and `-Pn` (the lab host is up; ICMP needs root), over `--top-ports`
  (`NMAP_TOP_PORTS`, default 1000). **No NSE vuln scripts** this phase. Each open port →
  one INFO `open_port` Finding with the `service` locator (`host:port/proto name`), the
  version banner in `evidence`/`raw`. Parses nmap `-oX -` with `xml.etree`.
- **gobuster profile** (`tools/gobuster.py`): content discovery, runs second. `gobuster
  dir` against the web target with the baked-in wordlist, **10 threads** (gentle, so the
  GET flood doesn't OOM the target). Juice Shop is a SPA that answers **200 with its
  Angular shell for any unknown path**, so the wrapper first probes a random path to
  measure that shell's length and passes it to `--exclude-length`; only responses that
  differ (real files/dirs) are reported. Each hit → a `GET /path` Finding via
  `normalize_endpoint()`. `classify_path()` flags interesting exposures (admin/panel →
  `exposed_panel`; `.git`/`.env`/backup/`.sql`/`/ftp` → `info_disclosure`;
  metrics/actuator → `info_disclosure` LOW); everything else is `content_discovery` INFO.
- **hydra profile** (`tools/hydra.py`): black-box auth brute-force. Per-target login details
  (`path`, field names, json/form, `failure` string) are CONFIG (`TARGET_AUTH` /
  `settings.auth_config`), not schema; a target with no auth config is a clean no-op. Drives
  `hydra http-post-form` against the login with the baked-in wordlists, `-t 4 -f` (gentle,
  stop at first hit) so it can't DoS the target. A crack → one HIGH `weak_credentials`
  Finding (endpoint via `normalize_endpoint`, evidence = the credential); no crack → none.
  `weak_credentials` has no white-box counterpart, so correlation leaves it **blackbox_only**
  (not forced to correlate). Juice Shop's login accepts both JSON and form bodies; we use
  **form** encoding (Hydra's native mode — Hydra 9.4's escaped-colon JSON content-type header
  in `http-post-form` is unreliable), which cleanly cracks `admin@juice-sh.op` / `admin123`.
- **sqlmap profile** (`tools/sqlmap.py`): a black-box **confirmation** wrapper, not a
  detector. It does not scan the target.
  - **Input:** the scan's own black-box `sqli` candidates (`load_sqli_candidates`:
    findings for this `scan_id` with `type="sqli"`, `source=blackbox`, excluding
    sqlmap's own). Candidates are deduped on `(endpoint, http_param)`. No candidates =
    a clean no-op (0 findings).
  - **Request replay:** `build_request()` reconstructs each candidate's HTTP request
    as a raw sqlmap request file (`-r`) from the detector's captured fields — the input
    vector (`raw["inputVector"]`) decides whether the param goes in the query string,
    JSON body, form body, header or cookie. The **host always comes from the validated
    `target.base_url`**, never the candidate's stored URL, so sqlmap can only ever hit
    the in-scope target. An un-reconstructable candidate is skipped and logged.
  - **Non-destructive flags** (`_BASE_FLAGS`): `--batch` (non-interactive),
    `--technique=BEU` (boolean/error/union only — no stacked queries, no slow
    time-based), `--level=3 --risk=2`, minimal proof (`--banner --current-user`), short
    timeouts. **Never** `--dump`, `--os-shell`, `--sql-shell` or any write. `--dbms`
    comes from `SQLMAP_DBMS` (default `sqlite`): the lab apps run SQLite, and a broken
    payload returns a 500 stack-trace page that otherwise misleads sqlmap's DBMS guess.
    `--ignore-code=401,500` lets it keep testing past the login's 401 baseline and that
    500 page.
  - **Why level 3 / risk 2:** the search break-out (`'))`) needs level ≥ 3, and the
    login auth-bypass needs the OR-based boolean payloads that only appear at risk ≥ 2.
  - **Output:** `parse_sqlmap_output()` (pure) keys on sqlmap's "identified the
    following injection point" banner. A confirmed point → a `sqli` Finding (`tool`
    `sqlmap`, severity HIGH, **confidence 0.9**), reusing the candidate's `endpoint`
    and `http_param`, with the proven techniques + DBMS in `evidence`. The original
    detector candidate is left untouched; the confirmation sits alongside it.
  - Per-candidate errors/timeouts are isolated (logged, skipped) so one candidate can't
    sink the rest. `SQLMAP_TIMEOUT_S` (default 600) bounds each candidate.
- **Semgrep profile** (`tools/semgrep.py`): the only **white-box** tool. It analyses
  SOURCE, not the running app, so `ensure_lab_url()` does NOT apply; its scope is the
  filesystem instead (see SAFETY). `semgrep scan --config <rules> --json --metrics=off
  --disable-version-check` over the mapped source, excluding `node_modules`/`dist`/`build`.
  - **Offline ruleset:** the curated in-repo `backend/semgrep/rules/` (no registry). It
    targets the server-side injection family; `sequelize-raw-query-sql-injection` catches
    Juice Shop's template-literal `sequelize.query(...)` in `routes/search.ts` and
    `routes/login.ts` — the **white-box `sqli` that pairs with the black-box `sqli`** the
    detectors/sqlmap confirmed. Per-target rule tuning is expected (as with nuclei/zap).
  - **Mapping:** `classify_semgrep()` maps rule-id keyword > CWE (shared taxonomy) >
    fallback. Severity from Semgrep (`ERROR`→high, `WARNING`→medium, `INFO`→low),
    confidence from `metadata.confidence`. Findings set `file_path` (repo-relative to the
    source root) + `line_no`; never an HTTP/recon locator.
  - **Filesystem scope:** `parse_semgrep_json` drops any result whose file resolves
    outside the source root, so a rule or symlink can't pull in code from elsewhere.
- **Bandit profile** (`tools/bandit.py`): the second white-box tool, **Python SAST only**.
  Same white-box filesystem scope as Semgrep (results outside the source root are dropped).
  Gated by `TARGET_LANGUAGES` — runs when the target's language is `python` (VAmPI), else a
  clean no-op (Juice Shop is `typescript`; its few stray `.py` test files are NOT scanned).
  `bandit -r <src> -f json` → `classify_bandit` maps test id (`B608` → `sqli`, shell →
  `command_injection`, ...) > CWE > fallback; `file_path`+`line_no`, severity/confidence from
  Bandit. On VAmPI, Bandit and Semgrep both flag `models/user_model.py:72`, so the confirmed
  `sqli` correlation groups black-box (ZAP) + Semgrep + Bandit — the white-box set is now both.
- **Correlation engine** (`core/correlation.py`) — the research contribution. A distinct
  STAGE (not a ToolWrapper) that runs after all tools, consumes the scan's findings, and
  produces `Correlation`s persisted to `correlations` (+ `correlation_findings` join).
  Recorded as a `correlation` entry in `tool_runs`; a failure there never fails a scan
  whose tools succeeded. A (re)run clears the scan's correlations with its findings.
  - **Matching key:** `type` + `endpoint`. A white-box finding has no endpoint, so a
    **pluggable Bridge** maps its `file_path` → the endpoint(s) it serves (via
    `normalize_endpoint()`, so the strings compare equal to black-box findings).
  - **Statuses:** `confirmed` (a white-box and a black-box finding share type + endpoint
    — grouped), `blackbox_only` (runtime finding, no source match), `whitebox_only`
    (source finding whose file serves no matched endpoint — e.g. the `codefixes`).
    Recon/discovery/tech types (`open_port`, `content_discovery`, `technology`) plus the
    `unclassified` FALLBACK_TYPE are excluded from correlation (`NON_CORRELATABLE_TYPES`).
    `unclassified` is excluded because two findings sharing only the "couldn't classify"
    fallback is not evidence of the same vuln — it produced the false `confirmed`
    correlations on VAmPI/Breakable Flask; excluding it makes confirmed precision 100%.
  - **Confidence (rule-based, explainable — no ML):** `confirmed` 0.95 if the black-box
    side is a proven exploit (sqlmap / confidence ≥ 0.9) else 0.85; `blackbox_only` 0.70
    if sqlmap-proven, 0.50 if a detector (conf ≥ 0.5), else 0.40; `whitebox_only` 0.30
    (static only, reachability unconfirmed). Every correlation stores a `rationale`.
  - **API:** `GET /scans/{id}` returns `correlations` (each with status, confidence,
    rationale, locators, linked `finding_ids`) and a `correlation_summary` (`by_status`
    and `by_type`), which makes the FP reduction visible — e.g. `sqli`:
    `{confirmed: 2, whitebox_only: 4}`.
- **Bridges** (`core/bridges/`) — pluggable `endpoints_for(file_path)`, selected per target
  by config (`TARGET_BRIDGES`, `host=a+b`; the first that builds is primary and its
  correlations are persisted). `build_bridges()` builds each (timed), omitting any that
  fail (no source, coverage app down) so correlation degrades gracefully. The engine is
  identical for every bridge — adding C required NO engine change.
  - **Bridge A = `StaticRouteBridge`** (`express_static`): parses `server.ts` route
    registration (`const search = require('./routes/search')` + `app.get('/rest/products/search',
    search())`) → `routes/<name>.ts` → endpoints. Instant. Limits: `app.use(...)` mounts
    and `:param` routes aren't bridged.
  - **Bridge C = `CoverageBridge`** (`coverage`): maps by OBSERVED execution. For each of
    the scan's black-box endpoints it probes the instrumented `juiceshop-cov` (benign
    request) under V8 precise coverage — `/start` (reset) → probe → `/delta` (files that
    ran) — and inverts endpoint→files to files→endpoints. Framework-agnostic; needs probing
    (slower than A). Coverage reports BUILT paths (`build/routes/search.js`);
    `normalize_coverage_path` maps them to Semgrep's repo-relative form (`routes/search.ts`)
    — path consistency is as critical here as endpoint normalisation. The harness is an
    in-process `-r cov-preload.js` (Node's built-in inspector, no target source edits).
  - **Flask/OpenAPI bridge** (`flask_openapi`, for VAmPI): connexion routes live in an
    OpenAPI spec (`openapi3.yml`), where each path+method has an `operationId`
    (`api_views.users.get_by_username`) → the VIEW file. Since VAmPI's SQLi is in a MODEL
    the view imports, the bridge **follows the view's local imports** (`ast`) and maps those
    files to the same endpoints too — otherwise the white-box finding in `models/user_model.py`
    would never correlate. Endpoints keep their path params (`/users/v1/{username}`); because
    black-box tools report concrete paths (`/users/v1/'`), `templatize_endpoint` (a bridge
    method, default identity, applied in the correlation STAGE not the engine) rewrites a
    concrete endpoint back to its template so the two sides match. This is the **third bridge
    implementation behind the same interface — the engine is still unchanged**, proving cross-
    stack correlation (Express/JS and Flask/Python).
  - **A-vs-C comparison** (`core/bridge_compare.py`): the correlation stage runs `correlate()`
    with each bridge and `summarize_comparison()` records, per bridge, the confirmed set +
    timing (build vs correlate), plus cross-bridge `agreements`/`disagreements`. Persisted
    to `scans.bridge_comparison` (JSONB, migration 0006), returned by `GET /scans/{id}`.
    On juiceshop, A and C both confirm the same 2 `sqli` pairs; A is an instant parse, C
    costs the probing.
- **AI orchestration** (`core/orchestrator.py`, Phase 5a). `POST /scans` takes `mode`
  (`fixed` default | `ai`); correlation runs after either, unchanged.
  - **`ai` mode:** a bounded function-calling loop. The LLM is shown the target + available
    tools and, after each tool, a COMPACT structured summary (type counts + sqli candidate
    endpoints — never raw evidence), and chooses one action per turn (`run_<tool>` | `finish`).
    Each chosen tool runs through the SAME `_run_tool` → `run()` → scope guard; the AI sits
    strictly above the wrappers and changes nothing below it.
  - **Bounded + safe:** actions are only the existing wrappers (+ finish), carry no target
    and no args (the model's invented args are ignored), so the AI can't change the target,
    invent actions or bypass `run()`. Tool output is DATA, never instructions
    (prompt-injection resistant). Hard guards hold regardless of the model.
  - **Rule-based fallback (always completes):** if the LLM is unreachable/misbehaves
    (`LLMError`), returns an invalid action, or hits `ORCHESTRATOR_MAX_STEPS`, the fixed
    pipeline runs whatever tools the AI didn't — so AI-mode coverage is always ≥ fixed mode.
    A scan-wide timeout (`SoftTimeLimitExceeded`) still fails the scan (not caught here).
  - **Decision log:** every step (AI-chosen or fallback) records `{step, action, reason,
    tool, outcome, source: ai|fallback, narration, result_summary, model, provider}` →
    `scans.decision_log` (migration 0007; all additive JSONB keys, no schema change), in
    `GET /scans/{id}`. Thesis evidence + debugging.
  - **Plain-language narration (Phase N, ADDITIVE — tool selection unchanged):** each step
    also carries a short, first-person, human `narration` (WHY) and a plain-language
    `result_summary` (WHAT it found). The model supplies the narration via an optional
    `narration` function-call argument (prompted for it); the orchestrator reads that arg for
    DISPLAY ONLY — it never influences which tool runs, so the action space and safety guards
    are unchanged. If the model omits it, narration falls back to the message content, then to a
    canned line. `result_summary` is built from finding counts with no extra LLM call
    (`orchestrator.summarize_result`, phrases in `_TYPE_PHRASE`, verb = flagged / confirmed /
    found). The rule-based fallback emits canned narration (`orchestrator.fallback_narration`,
    e.g. "Falling back to the standard checklist — running the web scanner next"). The
    provider+model that drove the run are stamped on each step at run time, so the dashboard
    shows the model actually in use (Groq vs Ollama) rather than a hard-coded label.
    **Honesty note for the write-up: narration was added AFTER the RQ3 runs, so the RQ3 numbers
    are on the pre-narration orchestrator** (the narration arg adds tokens and can cause minor
    behavioural drift; it does not change the selection logic).
  - **LLM interface** (`core/llm/`): provider-agnostic `LLMClient.chat(messages, tools)`.
    `LLM_PROVIDER` selects it per run (`_build_llm` in `tasks.py`): `OllamaClient` (local
    `qwen2.5:7b`, `OLLAMA_MODEL`, via `/internal/llm/chat`) or `GroqClient` (cloud,
    OpenAI-compatible, `GROQ_MODEL` default `llama-3.3-70b-versatile`, via
    `/internal/llm/openai`). Both normalise their reply into the same `LLMResponse`, so the
    orchestrator and engine are unchanged — a provider is a config swap. The local 7B is too
    slow on a CPU-only host (it times out → fallback), so **Groq is what makes a genuine
    LLM-driven run possible for RQ3**. `GroqClient` parses OpenAI tool-calls (arguments
    arrive as a JSON string, decoded here; the orchestrator ignores args anyway).
- **Dashboard** (`frontend/`, Phase 6): a React/Vite management UI, read/trigger only over the
  EXISTING API — it adds NO engine/orchestrator/tool/correlation behaviour. It runs as the
  `frontend` compose service (Vite dev server) on a new **`web`** bridge network shared with the
  backend; the lab (worker/tools/targets on `core`/`lab`) stays sealed. The browser loads it at
  `127.0.0.1:${FRONTEND_PORT:-5173}` and the dev server proxies `/api/*` to `http://backend:8000`
  (so same-origin, no CORS). Pages: a scans list + new-scan form (`POST /scans` with target+mode),
  and a scan detail that polls while running. The detail is visualisation-forward
  (`frontend/src/components/viz.jsx`): a **pipeline flow** strip (tools as a run, status +
  timing), a **severity donut** + **findings-by-type bars**, an **FP-reduction** bar
  (raw → confirmed per type), and a **correlation graph** drawing each confirmed vuln as a
  runtime-endpoint ↔ source-file link (the research contribution, visual). Plus the three
  correlation buckets (confidence/rationale/grouped findings), the AI decision log (ai mode),
  a **Methodology** panel showing the exact commands each tool ran (`tool_runs[].commands`),
  the bridge comparison, and a findings table where any row (or a grouped finding) opens an
  **evidence drawer** with the finding's `evidence` + raw tool output. The only backend
  additions are the read-only `GET /scans` (list, with bucket counts) and `GET /targets`,
  plus the additive per-tool `commands` recording.
  - **Legible report (Phase R, the default scan view):** a plain-language, impact-first report a
    non-expert can read at a glance, built **purely in the frontend** from the existing
    `GET /scans/{id}` data — no new scanning, no backend/engine/correlation change. `buildReport(scan)`
    (`frontend/src/report.js`, a pure, vitest-tested function) turns the raw data into a VERDICT
    (`action_required` when any correlation is `confirmed`, else `clear`; `pending` while running) and
    one card per CONFIRMED vulnerability: a human name, "what an attacker can do", the concrete
    **proof** (the strongest runtime finding's evidence — the sqlmap-extracted value / executed
    command, with `exploit_proven` true for sqlmap or confidence ≥ 0.9), "where" (endpoint ↔
    `file:line`), "how to fix", and a trust line. It also reports `screened_out` = correlatable
    findings (vuln classes, i.e. NOT in `NON_CORRELATABLE` — recon/discovery/tech/`unclassified`) that
    did NOT reach a confirmed correlation — the false-alarm reduction, stated as a user benefit. The
    **type → {name, impact, fix, verdict-fragment} mapping** lives in `report.js::IMPACT_FIX` (with a
    `FALLBACK` for unmapped types); keep its keys aligned with `core/taxonomy.py`. Rendered by
    `components/ReportView.jsx`; full technical detail stays available but SECONDARY (a collapsible
    per-card `<details>` + the existing tabs). A **Print / Save as PDF** button + an `@media print`
    block (`styles.css`) produce a clean plain-language handout (chrome, tabs and the dark proof
    terminal are restyled/hidden for paper).
  - **Security forecast redesign (Phase D, the current look):** the dashboard is written for
    NON-TECHNICAL readers first. Routes: `/` = **Apps** home (`pages/Home.jsx`: one card per lab
    target with a plain description, tech, documented flaw kinds and its latest warning, plus a
    mode switch and "Check this app"), `/scans` = all checks (`ScansList.jsx`), `/scans/:id` =
    detail. Every scan leads with a **warning level** and the **impact matrix**, built purely in
    the frontend by `forecast.js::forecast(scan)` (pure, vitest-tested): each correlation is placed
    by how sure (its engine status: in the code only / seen while attacking / both checks agree) ×
    how bad (worst linked severity: minor / moderate / serious); cells carry red / amber / yellow /
    none, and the scan's level is the highest non-empty cell (`clear` if none, `pending` while
    running). Red = a serious problem both checks agree on. This is a PRESENTATION of the engine's
    output, not a new engine claim. App descriptions live in `targets.js::TARGETS` (facts from each
    app's docs + `eval/ground_truth/`; `known` = answer-key entries) because `GET /targets` returns
    names only; add a target there when adding one to the lab. Scan-detail tabs (URL keys):
    `flag` (**Watch the attack**, the DEFAULT) · `details` · `console` (Step by step) · `overview`
    (Full results) | Technical: `correlation` (Cross-check) · `traffic` · `findings` · `method`
    (Commands).
  - **"Watch the attack" (Phase G, the default scan view):** the author's "Flagrunner" game
    (`components/FlagRun.jsx` + pure `flagrun.js`) wired to the REAL scan record — not the scripted
    sample. It reuses `watch.js::buildBeats` (the same real step list), so the AI drone runs the
    real tools, its bubble shows the real finding counts, the caption shows the real AI narration
    verbatim, the vault cracks as real findings land, and it **breaks open only at the real
    cross-check moment a vuln is CONFIRMED** (the climax = the research contribution). The loot is
    the real confirmed vulns (type + endpoint ↔ file:line). The fake scoreboard/rank/stars, the
    combination lock and the shield are DELETED; the real numbers are findings → issues → confirmed
    → not-confirmed(filtered) → time, all from the scan (`flagrun.js::runStats`, no invented value).
    Seekable replay + live follow. The Security forecast report (verdict, matrix, "what we found",
    fix cards) moved behind the **Details** tab, intact. The scripted sample still lives at the
    top-bar **Demo** link (`frontend/public/flag-capture.html`, labelled "not a real scan result");
    the real view carries no such label. This is a user-chosen exception to PRODUCT.md's
    no-hacker-styling rule, for the watch view only. The design system is documented in DESIGN.md
    (+ `.impeccable/design.json`). Type: Atkinson Hyperlegible Next/Mono (self-hosted, OFL). Still
    read/trigger only — no backend, engine, tool or correlation change.
- Enums are stored as strings with CHECK constraints (no native PG enums).
- Migrations are hand-reviewed. Constraint names follow `app/db/base.py`'s convention.
  In migrations, wrap full constraint names in `op.f("ck_findings_x")`. Without it,
  the convention gets applied a second time and names come out doubled.
- Keep it minimal. Don't add modules before a phase needs them.

## Common commands

```sh
docker compose up -d --build                           # start everything
docker compose exec backend alembic upgrade head       # create/upgrade schema
docker compose exec backend pytest -q                  # unit tests
curl http://127.0.0.1:8000/health                      # host port = BACKEND_PORT (default 8000)
curl -X POST http://127.0.0.1:8000/scans -H 'content-type: application/json' -d '{"target":"juiceshop"}'
curl http://127.0.0.1:8000/scans/<scan_id>
docker compose logs -f worker                          # per-tool / per-ZAP-phase progress
docker compose restart worker                          # Celery doesn't auto-reload code
# Dashboard: open http://127.0.0.1:5173 (FRONTEND_PORT). Vite proxies /api -> backend.
docker compose exec frontend npm test                  # light frontend tests (vitest)
```

Gotchas:
- After changing a network's settings (e.g. `internal`), run `docker compose down`
  then `up`. An in-place `up` re-attaches containers without their service-name
  DNS aliases, and `redis`/`postgres` stop resolving.
- Git Bash on Windows rewrites `/opt/...` arguments to `docker run`. Prefix the
  command with `MSYS_NO_PATHCONV=1`. (It also rewrites `/tmp/...` args to `docker compose
  exec`, which can create a stray `C:/...` folder inside a bind-mounted dir.)
- uvicorn `--reload` on the Windows bind mount picks up edits but can miss NEW files
  (e.g. a new router). Run `docker compose restart backend`.
- On this machine host port 8000 is used by another app, so `.env` sets
  `BACKEND_PORT=8001`: use `http://127.0.0.1:8001`, not 8000.

## Status

- **Phase 0 (done):** skeleton, compose lab, Finding model + migration, ToolWrapper
  interface + stub, `/health`.
- **Phase 1 (done):** `scans` table + FK, NucleiWrapper (pinned, offline), Celery
  worker + `run_scan`, `POST /scans` and `GET /scans/{id}`, all-internal worker
  networking. An end-to-end scan of Juice Shop returns 13 real findings (Swagger
  spec, Prometheus `/metrics`, missing security headers, SRI, tech detection).
- **Phase 2a (done):** ZAP (second black-box tool, active scan) as the `zap` daemon,
  ZapWrapper, multi-tool pipeline with per-tool isolation and `scans.tool_runs`,
  Celery time limits, shared `core/taxonomy.py`. An end-to-end Juice Shop scan
  (nuclei then zap) takes about 14 min and gives 13 nuclei + 62 ZAP findings,
  including **sqli** on `POST /rest/user/login` (`email`) and
  `GET /rest/products/search` (`q`). Juice Shop survives with no restarts.
  ZAP finds **no XSS** on Juice Shop unauthenticated: its XSS is DOM-based behind
  `#/search`, and the DOM-XSS rule didn't trigger. Expected to improve with
  authenticated scanning or sqlmap/other tools.
- **Phase 2b (done):** sqlmap (pinned 1.10.11, baked in, offline) as a black-box
  **confirmation** tool, running last in the pipeline. It reads the scan's own `sqli`
  candidates, replays each request (`-r`), and non-destructively confirms the
  exploitable ones as HIGH-confidence (0.9) `sqli` findings alongside the originals.
  An end-to-end Juice Shop scan (nuclei → zap → sqlmap) takes about 15 min and gives
  13 nuclei + 64 ZAP + 2 sqlmap findings (79 total). sqlmap confirms both ZAP
  candidates — `GET /rest/products/search` (`q`, boolean + error-based) and
  `POST /rest/user/login` (`email`, boolean-based JSON), both SQLite — so each sqli
  now has a 0.3-confidence detector finding and a 0.9-confidence confirmation beside
  it. First case of one tool's output driving the next. Juice Shop survives, 0 restarts.
- **Phase 2c (done):** nmap (recon) + gobuster (content discovery) as two black-box
  tools running BEFORE the detectors (`nmap,gobuster,nuclei,zap,sqlmap`). Schema change
  (approved): a `service` locator on Finding (migration 0004) so nmap recon
  (`host:port/service`) is a first-class Finding without abusing `endpoint`; recon types
  `open_port`/`content_discovery` are ignored by correlation. nmap and gobuster pinned +
  offline (gobuster+wordlist via `ADD --checksum`; nmap via pinned apt). gobuster handles
  the Juice Shop SPA 200-wildcard via a measured `--exclude-length`. An end-to-end scan
  (nmap → gobuster → nuclei → zap → sqlmap) takes about 19 min and gives 100 findings:
  nmap 1 (`open_port` on 3000) + gobuster 20 (incl. `/ftp` and
  `/api/experiments/configurations` flagged `info_disclosure`) + nuclei 13 + zap 64 +
  sqlmap 2. nmap can't fingerprint Juice Shop's API responses, so it reports port 3000
  as `ppp?` — faithful nmap output, kept as-is.
- **Phase 3 (done):** Semgrep (pinned 1.186.0, isolated venv, offline curated ruleset)
  as the first **white-box** tool, opening the source-analysis side. Juice Shop source
  v17.1.1 baked in read-only, pinned to the running image tag. `TARGET_SOURCES` maps a
  target → source dir (config, not schema); white-box tools no-op for an unmapped target.
  White-box scope is the filesystem (results outside the source root are dropped). An
  end-to-end scan (nmap → gobuster → nuclei → zap → semgrep → sqlmap) takes about 17 min
  and gives 106 findings: 100 black-box + 6 white-box Semgrep `sqli`, including
  `routes/search.ts:23` and `routes/login.ts:36` — the source behind the confirmed
  black-box `sqli` on `GET /rest/products/search` (`q`) and `POST /rest/user/login`
  (`email`). This is the correlation-ready pair. (The other 4 white-box `sqli` are in
  Juice Shop's own `data/static/codefixes/*.ts` challenge snippets — real raw-query code.)
  Juice Shop can crash-restart under load; per-tool isolation keeps a scan `done` and a
  transient restart only drops the tool running at that instant.
- **Phase 4 (done):** the black-box ↔ white-box **correlation engine** — the core
  contribution. A post-tool stage joins findings on `type` + `endpoint`, using a
  **pluggable Bridge** (bridge A = `StaticRouteBridge`, Express route parsing) to map a
  white-box file to the endpoint(s) it serves. Output: `confirmed` / `blackbox_only` /
  `whitebox_only` correlations with rule-based explainable confidence, persisted to the
  new `correlations` (+ join) tables (migration 0005). `GET /scans/{id}` returns them
  with a `correlation_summary` that makes the FP reduction visible. On juiceshop the 2
  known `sqli` (search, login) come back **confirmed** (high confidence, each linking the
  sqlmap-proven exploit + its white-box source line), and the 4 `codefixes` `sqli` come
  back **whitebox_only** (lower) — i.e. white-box `sqli` 6 → confirmed 2 + whitebox_only 4.
- **Phase 4b (done):** **Bridge C** (`CoverageBridge`) — dynamic, coverage-based file↔endpoint
  mapping — behind the same `Bridge` interface, proving the pluggable design (the correlation
  engine is byte-for-byte unchanged). A new `juiceshop-cov` lab service runs the SAME v17.1.1
  built from source under V8 precise coverage (in-process `-r cov-preload.js` harness, HTTP
  control port). Validated the coverage-capture mechanism on a toy app first. Per-target config
  now allows `express_static+coverage`; the A-vs-C comparison (`scans.bridge_comparison`,
  migration 0006, in `GET /scans/{id}`) reports both bridges' confirmed sets, agreements and
  timing — A and C both confirm the 2 known `sqli` pairs (A instant, C costs the probing).
- **Phase 5a (done):** AI orchestration — a local LLM "commander" (`qwen2.5:7b` via the
  host Ollama) drives the EXISTING wrappers in a bounded function-calling loop, as an
  alternative to the fixed pipeline (`POST /scans` `mode: fixed|ai`). Provider-agnostic LLM
  interface (cloud is a Phase 5b swap); rule-based fallback to the fixed pipeline so the scan
  always completes; per-step decision log (`scans.decision_log`, migration 0007). Safety:
  the sealed worker reaches the LLM ONLY via the backend proxy (`edge`→host Ollama); the AI
  can't change the target or bypass `run()`; tool output is untrusted data. Correlation runs
  after either mode, unchanged. Local model only — cloud LLMs are next.
- **Phase 2d (done):** **Hydra** (pinned 9.4, apt, offline) as a black-box auth brute-force
  tool, available to BOTH fixed and ai modes. Per-target login details are config
  (`TARGET_AUTH`); a baked-in small wordlist cracks Juice Shop's `admin@juice-sh.op` /
  `admin123` and stores a HIGH `weak_credentials` finding, which correlation leaves
  blackbox_only. Form encoding (Juice Shop accepts it) sidesteps Hydra 9.4's JSON-header
  quirk. No schema/safety change (new `type` string + auth config are configuration).
- **Phase 8a (done):** **VAmPI** (Python/Flask-connexion) as a SECOND target, proving
  cross-stack correlation. Built from a pinned commit (vulnerable mode), source baked for
  Semgrep. New **`flask_openapi` bridge** (parses the OpenAPI spec → view file, follows
  imports → model file, templatizes path params) behind the unchanged Bridge interface —
  the engine is untouched. A Python SQLi rule added to the Semgrep ruleset. Black-box reach
  for the JSON API via an **additive, config-gated ZAP OpenAPI import** (`TARGET_OPENAPI`;
  Juice Shop unaffected) through the backend's scope-checked `/internal/openapi/{target}`.
  A VAmPI scan yields a **CONFIRMED** `sqli` correlation: black-box `GET /users/v1/{username}`
  (ZAP) ↔ white-box `models/user_model.py:72` (Semgrep). Hydra no-ops for VAmPI (no auth
  config). Juice Shop scans unchanged.
- **Phase 8b (done):** **Bandit** (pinned 1.9.4, isolated venv, offline) as the SECOND
  white-box tool — Python SAST, gated by `TARGET_LANGUAGES` so it runs on VAmPI and no-ops
  on Juice Shop (TS/JS). Its findings feed correlation exactly like Semgrep's (engine
  unchanged): on VAmPI, Bandit (`B608`→`sqli`) and Semgrep both flag `models/user_model.py:72`,
  and the confirmed `sqli` correlation now groups all three contributors (ZAP black-box +
  Semgrep + Bandit). Available to both fixed and ai modes. The white-box set is Semgrep + Bandit.
- **Phase 6 (done):** React/Vite **management dashboard** (`frontend/`) over the existing API —
  scans list + new-scan form (target + mode), and a scan detail (polls while running) showing the
  FP-reduction summary, the three correlation buckets (confidence/rationale/grouped findings), the
  findings table, the AI decision log, per-tool outcomes, and the bridge comparison. Works for
  juiceshop and vampi. Runs as the `frontend` service on a new `web` network, proxying `/api` to the
  backend (lab stays sealed). Only additive read-only API (`GET /scans` list, `GET /targets`); the
  engine/orchestrator/tools/correlation are unchanged.
  - **Enriched (transparency + creative UI):** each tool now records its exact command(s)
    (`ToolRun.commands`, additive), surfaced in a **Methodology** panel; findings are clickable
    to an **evidence drawer** (evidence + raw tool output). The detail gained a **pipeline flow**,
    **severity donut**, **type bars**, **FP-reduction** bar, and a **correlation graph**
    (runtime ↔ source). Still read/trigger only — engine/orchestrator/tools/correlation unchanged.
- **Phase 6b (done):** **packet capture + Hepu + dashboard redesign.**
  - Capture: `sniffer-<target>` sidecars (see SAFETY) record every scan's traffic at the
    target. The worker runs one scan at a time (`--concurrency=1`), so a scan's
    `started_at..finished_at` window (±`CAPTURE_PAD_S`) IS its traffic; each request is
    attributed to a tool by the tool-run window it falls in. A Juice Shop scan: ~180k
    packets / ~120 MB / ~19.3k HTTP requests (nuclei 10.8k, gobuster 4.8k, zap 3.1k,
    sqlmap 606, hydra 8, nmap 5). Ring = 10 x 100 MB per target (~8 Juice Shop scans).
  - Hepu: read-only chat (see SAFETY). On the CPU-only host: brief ~2k chars; `warm` (called
    when the panel opens) reads it in ~55 s cold, then answers start in ~2 s and finish in
    ~25 s, streamed. `keep_alive: 30m` keeps the model loaded between questions.
  - Dashboard: sidebar shell, light/dark theme (system default), a scan detail with KPIs +
    tabs (Overview · Live console · Correlation · Traffic · Findings · Methodology), and the
    Hepu slide-in panel. All earlier features kept.
- **Phase R (done): the legible report.** A plain-language, impact-first report is now the DEFAULT
  scan view: a verdict (N confirmed, exploitable vulns — what an attacker could do — fix before
  deploying), one card per confirmed vuln (human name · impact · concrete proof · endpoint↔source ·
  fix · trust line), and the false-alarm reduction stated as a benefit (lower-priority findings
  screened out). Built purely in the frontend from existing `GET /scans/{id}` data (`report.js`
  generator + `ReportView.jsx`), vitest-tested; a Print/Save-as-PDF layout makes it a handout.
  Presentation layer only — engine/correlation/tools/data and the backend are unchanged; all prior
  tabs (Overview, Correlation, Traffic, Findings, Methodology, Live console) are kept as secondary
  technical detail.
- **Phase N (done): the AI narrates in plain language.** The orchestrator now attaches, per step,
  a first-person human `narration` (why) + a plain-language `result_summary` (what it found), the
  fallback path emits canned narration, and the provider/model is stamped per step so the console
  shows the real model (Groq vs Ollama, no more hard-coded `qwen2.5:7b`). ADDITIVE only — tool
  selection, correlation, tools and safety guards are unchanged; the narration arg is read for
  display, never for control flow. Exposed via the existing `scans.decision_log` (no schema
  change). Cleanups folded in: the AI-mode backend tests pin the LLM via `_build_llm` so pytest is
  green regardless of `LLM_PROVIDER`. **Narration was added AFTER the RQ3 runs — RQ3 numbers are on
  the pre-narration orchestrator (kept honest for the write-up).**
- **Phase D (done): "Security forecast" dashboard redesign for non-technical readers.** Replaces
  the lab-report look: Apps home with friendly target cards, a warning banner + 3×3 impact matrix
  (how sure × how bad) on every scan, plain-language tab names and step names, the live console
  as a step-by-step timeline, and "seen while attacking ↔ found in the code" evidence links on
  each confirmed problem. Frontend only (`forecast.js`, `targets.js`, `watch.js`, `Home.jsx`,
  `Forecast.jsx` new); every earlier tab and feature kept. DESIGN.md rewritten for the new system;
  concept-seed roll run 2026-12-17 (seed:72470463b5735c38), confirming the shipped direction.
- **Phase G (done): "Watch the attack" — the Flagrunner game on real data, now the default scan
  view.** The author's drone-and-vault animation (`components/FlagRun.jsx` + pure, tested
  `flagrun.js`) wired to the real scan record via `watch.js::buildBeats`: real tool steps, real AI
  narration verbatim, the vault breaking open at the real confirm (cross-check) moment, loot = the
  real confirmed vulns (endpoint ↔ file:line). Fake score/rank/lock/shield deleted; numbers are
  findings → issues → confirmed → not-confirmed → time, all from the scan. Seekable replay + live
  follow. The old `Watch.jsx` timeline is removed; the Security forecast report moved behind the
  **Details** tab. Frontend only; vitest 39/39. User-chosen exception to the no-hacker-styling rule
  (watch view only; recorded in PRODUCT.md).
- **Phase 8c (done): held-out test on NodeGoat, code + rules FROZEN** (only config added).
  Raw results: `eval/results/2026-11-26_nodegoat_heldout_frozen.json` (`eval/run_eval.py`).
  - fixed 12m19s, 215 findings, 34.3k HTTP requests; ai 15m55s, 157 findings, 25.8k requests.
    **0 confirmed in both** (predicted beforehand).
  - Why 0 (over-fitting, found by the held-out test): bridge A reads only `server.ts`/`app.ts`
    and only `require('./routes/x')` + `x()` call style; NodeGoat registers routes in
    `app/routes/index.js` as `handler.method`. Semgrep's `js-eval-code-injection` matches only
    template-literal eval (Juice Shop's shape), so it missed `eval(req.body.preTax)`
    (`app/routes/contributions.js:32`) -> 0 white-box findings.
  - ZAP reached logged-in pages (XSS on /profile, /memos, /signup, /login; open redirect on
    /learn?url=) because its spider used NodeGoat's open sign-up form. NoSQL injection on
    `/allocations/:id` (`threshold`) surfaced only as a low-confidence `path_traversal` (no
    `nosqli` class in the taxonomy).
  - ai vs fixed is NOT a fair comparison from one run: the AI chose all 8 tools in ~the same
    order (mostly with empty reasons), and ZAP's request count halved, likely CPU contention
    with the local 7B model + spider nondeterminism. Needs repeated runs.
  - Any fix to the bridge/rules after this is POST-HOC and must be reported as such.
- **Phase 7a (in progress): ground-truth evaluation.** `eval/ground_truth/<app>.toml` = an
  answer key per app, built ONLY from the app's own docs + its source at the pinned commit
  (every entry cites file:line evidence). `eval/score.py` (stdlib, host Python 3.11+) scores
  scans from the API: per-vuln black-box/white-box/confirmed, recall (all / in-scope = types
  the platform has a class for / reachable = in-scope and no login needed), precision of
  confirmed correlations vs raw high-severity black-box. Unmatched findings are listed for
  manual review, never auto-counted as false positives. Tests: `python -m unittest eval/test_score.py`.
  - Keys so far: vampi (9 documented), nodegoat (16 documented + 1 derived: reflected XSS
    in login/signup, same root cause as A3), juiceshop (46 documented + 1 derived; one entry
    per ROOT CAUSE, so all 107 challenges map to an entry or to `[excluded]` with a reason).
    The Juice Shop key records `runtime_enabled=false` for the 10 "Danger Zone" code paths
    Docker disables (`safetyMode:auto`), so the fairest denominator excludes code that is
    off at runtime; the scorer's "reachable" now also drops those.
  - First scores (`eval/results/2026-11-30_scores_*.json`): VAmPI recall 2/9 all, 2/2
    in-scope; NodeGoat fixed 4/17 all, 4/7 in-scope, 0 confirmed; Juice Shop fixed & ai both
    5/47 all, 5/11 reachable, confirmed precision 2/2 (the login & search sqli). Most
    documented vulns are outside the taxonomy (access control, mass assignment, business
    logic, ...). The two mis-scored Juice Shop rows are now FIXED (post-hoc, 2026-12-22,
    keys + scorer; re-scored on scan 5e1f57fc -> `eval/results/2026-12-22_juiceshop_phase7a_scorerfix.json`;
    they cancel in aggregate and the headline precision 2/2 & raw-high 5/5 are unchanged, recall
    reachable moves 5/11 -> 5/10 as JS-23 leaves the denominator): JS-19 `/ftp` now matches via a
    new per-entry `accept_types=["info_disclosure"]` (gobuster's coarser-but-valid label for the
    browsable dir); JS-23 error-handling is now `manual=true` (its `*` info_disclosure match would
    wrongly credit the /ftp listing, so it is scored by hand and left OUT of the recall denominator).
    The scorer gained `type_matches`/`accept_types` and a `manual` flag (`eval/test_score.py` +2
    tests, 9/9 green). The other `*` rows were reviewed and left as-is: JS-25 (auth_bypass) is a
    true miss not currently credited; NG-A5's missing-header `*` is a correct app-wide match; NG-A6
    is out-of-taxonomy so never credited.
  - **Found a false confirmation in the engine (FIXED 2026-12-08, post-hoc, user-approved):**
    on VAmPI, ZAP `unclassified` (POST /users/v1/login) + Bandit `unclassified` (config.py:13,
    really the weak JWT key) were "confirmed" only because they share the FALLBACK type and the
    flask bridge maps config.py (imported by every view) to every endpoint. So VAmPI confirmed
    precision was 1/2. Fix: `unclassified` is now in `NON_CORRELATABLE_TYPES`, so the fallback
    never correlates (recon types already were). Across the RQ3 batch this was the ONLY source
    of false confirmations — every typed confirmation was correct — so excluding it makes
    confirmed precision 100% on every app/mode (see `eval/results/2026-12-08_rq3_confirmed_precision.json`,
    `confirmed_typed_only`). Hardcoded secrets still have no type (a future `hardcoded_secret` class).
  - ZAP names OpenAPI path params `«username»` in `http_param` (the scorer normalises it).
- **Phase 8d (done): second held-out app — Breakable Flask (a plain-Flask target).**
  `stephenbradshaw/breakableflask` (MIT, pinned commit `553e8b2f`) as a 4th target: a single-file
  Flask app with a CLASSIC, tool-detectable SQLi (+ OS command injection, `eval` RCE, XXE, SSTI,
  JWT bypass, pickle, padding oracle). Chosen over a picoCTF/DUCTF CTF challenge because CTF
  trick-SQLi evades sqlmap (puzzles, not scanner food) and CTF challenges often have no licence.
  Sealed like every target (`lab` only, no `ports:`, + `sniffer-breakableflask`); source baked at
  `/opt/sources/breakableflask`.
  - **New 4th bridge `FlaskRouteBridge` (`flask_decorator`, `bridges/flask_route.py`):** parses
    `@app.route(...)` decorators with `ast` -> {source file: endpoints}. Engine UNCHANGED (4th
    bridge behind the same interface). Known limit: a single-file app maps `main.py` -> ALL its
    endpoints (file granularity), so it over-maps; per-type confirmation still holds because the
    join is type+endpoint. Config: `target_bridges` += `breakableflask=flask_decorator`,
    `target_languages` += python, `target_sources`/`LAB_*` updated.
  - **Result (`eval/ground_truth/breakableflask.toml`, 8 documented + 1 derived; scores in
    `eval/results/2026-11-30_scores_breakableflask.json`):** fixed scan recall 4/9 all, 4/7
    reachable, **2 CONFIRMED** (`sqli` main.py:484 via ZAP+sqlmap+Bandit; `command_injection`
    main.py:172 via ZAP+Bandit), **confirmed precision 2/2 (100%) vs raw high-sev black-box 5/10
    (50%)**. This is the RQ2 win: held-out NodeGoat (frozen) got 0 confirmed; breakableflask gets
    2 once the Flask bridge is added (the bridge was the missing adapter). ZAP also flagged SSTI;
    Bandit found the `eval` RCE (white-box only); XXE/JWT/pickle/padding-oracle missed (honest
    automated-tool limit).
  - **Caveats (honest):** (1) the `ai`-mode run's local 7B LLM TIMED OUT -> rule-based fallback
    completed it, so it is NOT a valid ai-vs-fixed comparison (needs the cloud LLM + repeated runs).
    (2) that fallback run independently REPRODUCED the `unclassified` false-confirmation bug
    (Bandit `unclassified` on a Crypto import + ZAP `unclassified` on `/user/login`, joined by the
    single-file bridge) -> ai confirmed precision 2/3. Second witness for the pending "stop
    correlating `unclassified`" fix. (3) Building a new target image: the WORKER is a SEPARATE
    image from the backend (`secplat-worker` vs `secplat-backend`, same `./backend` context) -
    rebuild BOTH or Semgrep/Bandit fail with "mapped source directory does not exist".
- **Phase 5b (in progress): cloud LLM via Groq, to unblock RQ3.** A `GroqClient`
  (OpenAI-compatible) behind the existing `LLMClient`, selected by `LLM_PROVIDER=groq`
  (`_build_llm` in `tasks.py`); default model `llama-3.3-70b-versatile` (`GROQ_MODEL`). It
  keeps the sealed-lab model exactly: the worker still calls ONLY the backend proxy, whose
  new `/internal/llm/openai` forwards to the one fixed upstream `api.groq.com` with
  `GROQ_API_KEY` attached **on the backend only** (env-only, gitignored, never logged; the
  worker never holds it and can't reach Groq — verified). The orchestrator/engine/tools are
  unchanged beyond the provider seam; the system prompt now requires a reason per step. New
  **RQ3 eval runner** `eval/run_rq3.py`: 3 runs/mode/app, aggregates seconds/findings/
  confirmed with variance, and flags each `ai` run genuinely LLM-driven vs fell-back
  (`is_llm_driven`) so only real LLM runs count. Tests mock the LLM (no real API calls):
  `backend/tests/test_groq.py`, `eval/test_run_rq3.py`. **To use:** put `GROQ_API_KEY` in
  `.env`, set `LLM_PROVIDER=groq`, `docker compose up -d backend worker`, then a `mode:"ai"`
  scan drives Groq (decision log shows real AI choices, no timeout). A no-key/local config
  still works unchanged (Ollama path). Then: authenticated ZAP; the full `ai`-vs-`fixed`
  eval across apps.
- **Open decisions:** the `type` taxonomy (consider anchoring it to CWE IDs), and
  how white-box `file_path` maps to black-box `endpoint` during correlation (route
  extraction). Nuclei `confidence` is a flat 0.5 for now.
