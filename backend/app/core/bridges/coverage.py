"""Bridge C — CoverageBridge: map file <-> endpoint by OBSERVED execution.

Instead of parsing routes (bridge A), this probes the instrumented Juice Shop (built
from the same v17.1.1 source, run under V8 precise coverage) and records which source
files actually execute for each endpoint:

    /start  (control) -> reset the coverage counters
    <probe> (app)     -> a benign request to the endpoint, which runs its handler
    /delta  (control) -> the source files whose code executed since /start

Per-endpoint attribution comes from `Profiler.takePreciseCoverage` resetting counters on
each call, so a delta reflects only that probe. This is framework-agnostic and grounded
in real execution. Coverage reports BUILT paths (`.../build/routes/search.js`); we
normalise them to the SAME repo-relative form Semgrep uses (`routes/search.ts`) so a
white-box finding's `file_path` matches — path consistency matters as much here as
endpoint normalisation does for black-box.

Same `Bridge` interface as A; the correlation engine is unchanged.
"""

import logging
from collections import defaultdict
from collections.abc import Callable, Iterable

import httpx

from app.core.bridges.base import Bridge

log = logging.getLogger(__name__)

Prober = Callable[[str, str], list[str]]  # (method, path) -> raw coverage file urls


def normalize_coverage_path(url: str) -> str | None:
    """'file:///juice-shop/build/routes/search.js' -> 'routes/search.ts'.

    Returns None for anything not under the app's compiled `build/` tree (node
    internals, node_modules, native addons), so only first-party source is mapped.
    """
    if not url:
        return None
    path = url[7:] if url.startswith("file://") else url
    marker = "/build/"
    idx = path.find(marker)
    if idx < 0:
        return None
    rel = path[idx + len(marker):]
    if not rel or "node_modules/" in rel:
        return None
    return rel[:-3] + ".ts" if rel.endswith(".js") else rel


def _http_prober(app_url: str, control_url: str, timeout_s: int) -> Prober:
    # Short connect timeout so an unreachable coverage app fails fast (the whole bridge is
    # then omitted after one attempt) instead of stalling the scan per endpoint.
    timeout = httpx.Timeout(timeout_s, connect=3.0)
    app = httpx.Client(base_url=app_url, timeout=timeout)
    control = httpx.Client(base_url=control_url, timeout=timeout)

    def probe(method: str, path: str) -> list[str]:
        control.get("/start")  # reset coverage baseline (control errors propagate: app down)
        try:
            body = {} if method.upper() in {"POST", "PUT", "PATCH"} else None
            app.request(method, path, json=body, follow_redirects=False)
        except httpx.HTTPError:
            pass  # a handler that errors or 4xx/5xx still EXECUTED — that's what we measure
        return control.get("/delta").json().get("files", [])

    return probe


class CoverageBridge(Bridge):
    name = "coverage"

    def __init__(
        self,
        endpoints: Iterable[str],
        *,
        prober: Prober | None = None,
        app_url: str | None = None,
        control_url: str | None = None,
        timeout_s: int = 10,
    ) -> None:
        probe = prober or _http_prober(app_url or "", control_url or "", timeout_s)
        endpoint_list = list(endpoints)
        self._file_to_eps: dict[str, set[str]] = defaultdict(set)
        for endpoint in endpoint_list:
            method, _, path = endpoint.partition(" ")
            if not path:
                continue
            for raw in probe(method, path):
                norm = normalize_coverage_path(raw)
                if norm:
                    self._file_to_eps[norm].add(endpoint)
        log.info("coverage bridge: %s source files mapped from %s probed endpoints",
                 len(self._file_to_eps), len(endpoint_list))

    def endpoints_for(self, file_path: str) -> list[str]:
        return sorted(self._file_to_eps.get(file_path, set()))
