from functools import lru_cache
from typing import Any

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://secplat:secplat@localhost:5432/secplat"
    redis_url: str = "redis://localhost:6379/0"

    # Comma-separated hostnames black-box tools may target. Anything else is refused.
    lab_allowed_hosts: str = "juiceshop"
    # Comma-separated "host=base_url" pairs: how to reach each named lab target.
    # Only a lookup table. Every URL still has to pass the LAB_ALLOWED_HOSTS guard.
    lab_target_urls: str = "juiceshop=http://juiceshop:3000"

    # Ordered, comma-separated wrappers a scan runs (see workers/tasks.py).
    # recon (nmap) -> discovery (gobuster) -> detect (nuclei, zap, hydra) -> white-box
    # (semgrep) -> confirm (sqlmap). sqlmap runs last (it needs the detectors' sqli
    # candidates); a white-box tool no-ops for a target with no mapped source.
    scan_tools: str = "nmap,gobuster,nuclei,zap,hydra,semgrep,bandit,sqlmap"

    # Comma-separated "host=source_path" pairs: where each target's SOURCE is baked in
    # for white-box analysis. A target absent here -> white-box tools cleanly no-op.
    target_sources: str = "juiceshop=/opt/sources/juice-shop,vampi=/opt/sources/vampi,nodegoat=/opt/sources/nodegoat,breakableflask=/opt/sources/breakableflask"

    # host -> OpenAPI spec path. For JSON-API targets with no spiderable HTML, ZAP imports
    # the spec (via the backend's /internal/openapi/{target}, which rewrites `servers` to an
    # absolute URL) so it learns the endpoints to scan. A target absent here is spidered as
    # usual (Juice Shop), so this is additive and leaves existing targets unchanged.
    target_openapi: dict[str, str] = Field(default_factory=lambda: {"vampi": "/openapi.json"})

    # Comma-separated "host=bridge_name[+bridge_name...]" pairs: which file->endpoint
    # bridge(s) correlate a target. Multiple (e.g. "express_static+coverage") enables the
    # A-vs-C comparison; the FIRST that builds is primary (its correlations are persisted).
    # A target absent here -> no bridge (white-box findings stay whitebox_only).
    # nodegoat (held-out target) uses the EXISTING Express bridge unchanged, by design: the
    # held-out test measures how far the frozen platform generalises.
    target_bridges: str = "juiceshop=express_static+coverage,vampi=flask_openapi,nodegoat=express_static,breakableflask=flask_decorator"

    # Bridge C (coverage): the instrumented, from-source Juice Shop lab service. The app
    # port serves benign probes; the control port drives V8 precise coverage. Lab-only.
    coverage_app_url: str = "http://juiceshop-cov:3000"
    coverage_control_url: str = "http://juiceshop-cov:9300"
    coverage_probe_timeout_s: int = 10

    # AI orchestration (Phase 5a). The LLM is reached ONLY via the backend LLM proxy:
    # the sealed worker calls `llm_proxy_url` (on `core`); the backend (on `edge`) is the
    # single egress point and forwards to the host Ollama (`ollama_url`). The worker never
    # gets internet egress. `ollama_model` is config so a bigger/newer model is a swap.
    ollama_url: str = "http://host.docker.internal:11434"   # used by the backend proxy only
    ollama_model: str = "qwen2.5:7b"
    llm_proxy_url: str = "http://backend:8000/internal/llm"  # used by the worker orchestrator
    llm_timeout_s: int = 120
    orchestrator_max_steps: int = 12

    # LLM provider for the orchestrator: "ollama" (local, via proxy -> host Ollama) or
    # "groq" (cloud, OpenAI-compatible, via the proxy's /openai forwarder). Both stay
    # available; the local 7B is too slow on a CPU-only host, so Groq unblocks RQ3.
    llm_provider: str = "ollama"
    # Groq (cloud). The API key comes ONLY from the GROQ_API_KEY env var and lives ONLY on
    # the backend (the single egress point); the sealed worker never holds it and cannot
    # reach api.groq.com. base_url/model are config so the hosted model is a swap.
    groq_api_key: str = ""
    groq_base_url: str = "https://api.groq.com/openai/v1"
    groq_model: str = "llama-3.3-70b-versatile"
    # Celery soft limit for a whole scan: SoftTimeLimitExceeded -> scan `failed`.
    # The hard limit (+300 s) is only a backstop for a hung worker.
    scan_soft_time_limit_s: int = 7200

    # nmap recon: a connect scan (-sT, no raw sockets) with service/version detection
    # over the top N ports. No heavy NSE vuln scripts this phase.
    nmap_top_ports: int = 1000
    nmap_timeout_s: int = 300

    # gobuster content discovery against the web target, using the baked-in wordlist.
    # Gentle thread count so it doesn't OOM a target (the Juice Shop lesson).
    gobuster_wordlist: str = "/opt/wordlists/common.txt"
    gobuster_threads: int = 10
    gobuster_timeout_s: int = 600

    # Hydra auth brute-force: small baked-in credential wordlists + gentle threads so it
    # can't DoS the target. Per-target login details live in `target_auth` (config, not
    # schema): path, field names, JSON vs form, and the failure indicator string.
    hydra_users_wordlist: str = "/srv/hydra/users.txt"
    hydra_pass_wordlist: str = "/srv/hydra/pass.txt"
    hydra_threads: int = 4
    hydra_timeout_s: int = 180
    # host -> {method, path, user_field, pass_field, json, failure}. Override via TARGET_AUTH
    # (JSON). A target absent here -> Hydra cleanly no-ops.
    target_auth: dict[str, dict[str, Any]] = Field(
        default_factory=lambda: {
            # Juice Shop's login accepts BOTH JSON and form-encoded bodies; we use form
            # (json: false), Hydra's native http-post-form mode, which cleanly cracks the
            # real admin credential. (Hydra 9.4's escaped-colon header handling for a JSON
            # content-type in http-post-form is unreliable, so we avoid it here.)
            "juiceshop": {
                "method": "POST", "path": "/rest/user/login",
                "user_field": "email", "pass_field": "password",
                "json": False, "failure": "Invalid email or password",
            }
        }
    )

    nuclei_templates_dir: str = "/opt/nuclei-templates"
    nuclei_timeout_s: int = 1800

    zap_api_url: str = "http://zap:8080"
    zap_api_key: str = ""
    zap_timeout_s: int = 3600  # hard deadline for one ZAP run (spiders + active scan)
    # Where ZAP fetches the rewritten OpenAPI spec from (the backend, reachable on `lab`).
    backend_internal_url: str = "http://backend:8000"

    # Packet capture: the sniffer-<target> sidecars write ring-buffer pcaps to
    # <capture_dir>/<target>/; the backend mounts it READ-ONLY and slices per scan.
    capture_dir: str = "/caps"
    capture_pad_s: float = 2.0  # widen the scan window a little at both ends

    # Hepu (read-only scan explainer chat). A smaller model than the orchestrator's: on a
    # CPU-only host the 7B is too slow for interactive chat. Swap to 7B on a GPU host.
    hepu_model: str = "qwen2.5:3b-instruct"
    hepu_num_ctx: int = 4096
    hepu_timeout_s: int = 300

    # sqlmap is a baked-in CLI (see backend/Dockerfile); it confirms sqli candidates.
    sqlmap_path: str = "/opt/sqlmap/sqlmap.py"
    sqlmap_timeout_s: int = 600  # per-candidate deadline for one sqlmap confirmation
    # The lab apps run SQLite (Juice Shop). Forcing the DBMS is necessary because a
    # broken payload returns a 500 stack-trace page that misleads sqlmap's DBMS
    # heuristic. Empty = let sqlmap auto-detect (for a future non-SQLite target).
    sqlmap_dbms: str = "sqlite"

    # Semgrep white-box static analysis: isolated venv binary + the baked-in, offline
    # curated ruleset (see backend/semgrep/rules/). No registry fetch at runtime.
    semgrep_bin: str = "/opt/semgrep-venv/bin/semgrep"
    semgrep_rules_dir: str = "/srv/semgrep/rules"
    semgrep_timeout_s: int = 600

    # Bandit white-box SAST (Python only), isolated venv binary. Gated by target language:
    # it runs only on Python targets (Juice Shop has stray .py test files, so .py presence
    # alone isn't enough to decide). A non-Python / unmapped target -> clean no-op.
    bandit_bin: str = "/opt/bandit-venv/bin/bandit"
    bandit_timeout_s: int = 300
    target_languages: dict[str, str] = Field(
        default_factory=lambda: {"juiceshop": "typescript", "vampi": "python", "nodegoat": "javascript",
                                 "breakableflask": "python"}
    )

    @property
    def allowed_hosts(self) -> frozenset[str]:
        return frozenset(h.strip().lower() for h in self.lab_allowed_hosts.split(",") if h.strip())

    @property
    def scan_tool_names(self) -> list[str]:
        return [t.strip().lower() for t in self.scan_tools.split(",") if t.strip()]

    @property
    def target_urls(self) -> dict[str, str]:
        pairs = (p.split("=", 1) for p in self.lab_target_urls.split(",") if "=" in p)
        return {host.strip().lower(): url.strip() for host, url in pairs}

    @property
    def source_paths(self) -> dict[str, str]:
        pairs = (p.split("=", 1) for p in self.target_sources.split(",") if "=" in p)
        return {host.strip().lower(): path.strip() for host, path in pairs}

    def auth_config(self, host: str) -> dict[str, Any] | None:
        """Per-target login details for Hydra, or None (-> Hydra no-ops)."""
        return self.target_auth.get(host.strip().lower())

    @property
    def bridge_names(self) -> dict[str, list[str]]:
        pairs = (p.split("=", 1) for p in self.target_bridges.split(",") if "=" in p)
        return {
            host.strip().lower(): [n.strip() for n in names.split("+") if n.strip()]
            for host, names in pairs
        }


@lru_cache
def get_settings() -> Settings:
    return Settings()
