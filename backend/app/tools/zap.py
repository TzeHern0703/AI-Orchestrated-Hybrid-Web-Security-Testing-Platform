"""OWASP ZAP black-box wrapper (active scan).

ZAP runs as the `zap` compose service (pinned image, `-silent`, `lab` network only)
and is driven through its JSON API. Every ZAP run:
  1. starts a fresh ZAP session (no alerts left over from earlier scans; retry-safe)
  2. switches ZAP to *protect* mode and puts only the target in scope, so ZAP itself
     refuses to attack anything outside the lab target (on top of ensure_lab_url)
  3. spiders (traditional + AJAX, since Juice Shop is a SPA), waits for passive scan
  4. active-scans with a curated injection-focused policy, throttled for the target
  5. returns the alerts for the target as Findings
Callers MUST go through `ToolWrapper.run()` so the scope guard applies.
"""

import logging
import re
import time
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from app.core.config import get_settings
from app.core.endpoints import normalize_endpoint
from app.core.findings import Finding, Severity, Source
from app.core.taxonomy import FALLBACK_TYPE, GENERIC_CWE, SPECIFIC_CWE, cwe_key
from app.tools.base import Target, ToolWrapper

log = logging.getLogger(__name__)

SCAN_POLICY = "lab-injection"

# Active rules in our policy (ZAP 2.17.0 ascanrules). Left out on purpose:
# 40044 Billion Laughs and 30001/30002 overflow/format-string (they can crash the
# target), 10104 UA fuzzer (noise), and CVE probes irrelevant to the lab apps
# (Heartbleed, Log4Shell, Spring4Shell, React2Shell, Shellshock, CVE-2012-1823).
ACTIVE_RULES: tuple[int, ...] = (
    0,  # Directory Browsing
    6, 7,  # Path Traversal, Remote File Inclusion
    20019,  # External Redirect
    40003,  # CRLF Injection
    40009,  # Server Side Include
    40012, 40014, 40016, 40017, 40026,  # XSS: reflected, persistent (+prime/spider), DOM
    40018, 40019, 40020, 40021, 40022, 40027,  # SQL injection (+ time-based variants)
    40034, 40035,  # .env leak, hidden files
    90019, 90020, 90037,  # code injection, OS command injection (+ time-based)
    90021, 90023, 90035, 90036,  # XPath, XXE, SSTI (+ blind)
)

_STATIC = r"\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|map)"
STATIC_ASSET = re.compile(_STATIC + r"$", re.IGNORECASE)  # matched on the URL path

# Requests the active scanner skips: static assets and Socket.IO long-polling.
SCAN_EXCLUDES = (
    r".*" + _STATIC + r"(\?.*)?$",
    r".*/socket\.io/.*",
)
# URLs left out of the context entirely (never spidered, scanned or reported).
# Error pages that leak stack traces ("at /app/routes/x.js:39:13") would otherwise be
# spidered as relative links, and an SPA answers 200 for any path, so the junk cascades.
CONTEXT_EXCLUDES = (r".*\.\w+:\d+:\d+.*",)

# ZAP pluginId -> our vuln class. Checked before CWE.
PLUGIN_TYPES: dict[str, str] = {
    **dict.fromkeys(("40018", "40019", "40020", "40021", "40022", "40024", "40027"), "sqli"),
    **dict.fromkeys(("40012", "40014", "40016", "40017", "40026"), "xss"),
    "6": "path_traversal",
    "7": "file_inclusion",
    "0": "directory_listing",
    "20019": "open_redirect",
    "40003": "crlf_injection",
    **dict.fromkeys(("90020", "90037", "10048"), "command_injection"),
    **dict.fromkeys(("90019", "20018"), "rce"),
    "90021": "xpath_injection",
    "90023": "xxe",
    **dict.fromkeys(("90035", "90036"), "ssti"),
    # passive rules
    **dict.fromkeys(("10038", "10020", "10021", "10035", "10063", "90004"), "missing_security_header"),
    **dict.fromkeys(("10098", "40040"), "cors_misconfig"),
    **dict.fromkeys(("10202", "20012"), "csrf"),
    **dict.fromkeys(
        ("10036", "10037", "10096", "10027", "10023", "90022", "10024", "40034", "40035", "10045", "20017",
         "2", "3"),  # 2 private IP disclosure, 3 session ID in URL
        "info_disclosure",
    ),
    **dict.fromkeys(("90003", "10017"), "misconfiguration"),  # missing SRI, cross-domain JS
    "10109": "technology",  # "Modern Web Application"
}

_SEVERITY = {
    "informational": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
}
# ZAP's own confidence in the alert (not yet our correlated confidence).
_CONFIDENCE = {"false positive": 0.0, "low": 0.3, "medium": 0.5, "high": 0.7, "confirmed": 0.9}


def classify(alert: dict[str, Any]) -> str:
    plugin = str(alert.get("pluginId", ""))
    if plugin in PLUGIN_TYPES:
        return PLUGIN_TYPES[plugin]
    cwe = cwe_key(alert.get("cweid", ""))
    return SPECIFIC_CWE.get(cwe) or GENERIC_CWE.get(cwe) or FALLBACK_TYPE


def parse_zap_alerts(alerts: Iterable[dict[str, Any]], scan_id: UUID, tool: str = "zap") -> list[Finding]:
    """Convert ZAP alerts (core/view/alerts) into Findings.

    - Active-scan alerts (those with an `inputVector`) are always kept.
    - Passive alerts on static assets (.js/.css/images/fonts) are dropped. ZAP raises
      header/CORS rules on every asset (about 160 alerts on Juice Shop), which is noise
      for correlation.
    - ZAP raises a rule once per concrete URL, so alerts with the same
      (pluginId, endpoint, http_param) after normalisation are duplicates. Only the
      first is kept, so `/search?q=apple` and `/search?q=pear` give one finding.
    """
    findings: list[Finding] = []
    seen: set[tuple[str, str, str | None]] = set()
    for alert in alerts:
        active = bool(alert.get("inputVector"))
        endpoint = normalize_endpoint(alert.get("method") or "GET", alert.get("url") or "")
        if not active and STATIC_ASSET.search(endpoint):
            continue
        # `param` names the attacked input only for active-scan alerts. For passive
        # alerts it is e.g. the offending response header, not a request parameter.
        param = (alert.get("param") or None) if active else None
        key = (str(alert.get("pluginId")), endpoint, param)
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            Finding(
                scan_id=scan_id,
                type=classify(alert),
                source=Source.BLACKBOX,
                tool=tool,
                endpoint=endpoint,
                http_param=param,
                severity=_SEVERITY.get(str(alert.get("risk", "")).lower(), Severity.INFO),
                confidence=_CONFIDENCE.get(str(alert.get("confidence", "")).lower(), 0.5),
                evidence=_evidence(alert),
                raw=alert,
            )
        )
    return findings


class ZapError(RuntimeError):
    pass


class ZapClient:
    """Minimal ZAP JSON API client (GET /JSON/<component>/<view|action>/<name>/)."""

    def __init__(self, base_url: str, api_key: str, transport: httpx.BaseTransport | None = None):
        self._http = httpx.Client(
            base_url=base_url, headers={"X-ZAP-API-Key": api_key}, timeout=60, transport=transport
        )

    def view(self, component: str, name: str, **params: Any) -> dict[str, Any]:
        return self._call(component, "view", name, params)

    def action(self, component: str, name: str, **params: Any) -> dict[str, Any]:
        return self._call(component, "action", name, params)

    def _call(self, component: str, kind: str, name: str, params: dict[str, Any]) -> dict[str, Any]:
        query = {k: str(v).lower() if isinstance(v, bool) else str(v) for k, v in params.items()}
        resp = self._http.get(f"/JSON/{component}/{kind}/{name}/", params=query)
        if resp.status_code != 200:
            raise ZapError(f"{component}/{name}: HTTP {resp.status_code} {resp.text[:300]}")
        return resp.json()

    def close(self) -> None:
        self._http.close()


class ZapWrapper(ToolWrapper):
    name = "zap"
    source = Source.BLACKBOX

    def __init__(
        self,
        attack_strength: str = "MEDIUM",
        threads_per_host: int = 2,  # low on purpose: the active scan must not OOM the target
        spider_minutes: int = 2,
        ajax_spider_minutes: int = 4,
        active_scan_minutes: int = 30,
        rule_minutes: int = 4,  # cap per rule, so one slow rule can't eat the budget
        timeout_s: int | None = None,
        poll_s: float = 5.0,
        transport: httpx.BaseTransport | None = None,  # tests inject a fake ZAP here
    ) -> None:
        settings = get_settings()
        self.api_url, self.api_key = settings.zap_api_url, settings.zap_api_key
        # Additive: a target with a configured OpenAPI spec (a JSON API with no spiderable
        # HTML, e.g. VAmPI) is learned via spec import instead of spidering. Targets absent
        # here (Juice Shop) are spidered exactly as before.
        self.target_openapi = settings.target_openapi
        self.backend_url = settings.backend_internal_url.rstrip("/")
        self.attack_strength = attack_strength
        self.threads_per_host = threads_per_host
        self.spider_minutes = spider_minutes
        self.ajax_spider_minutes = ajax_spider_minutes
        self.active_scan_minutes = active_scan_minutes
        self.rule_minutes = rule_minutes
        self.timeout_s = timeout_s or settings.zap_timeout_s
        self.poll_s = poll_s
        self.transport = transport

    def _run(self, target: Target, scan_id: UUID) -> list[Finding]:
        assert target.base_url  # guaranteed by ToolWrapper.run()
        base = target.base_url.rstrip("/")
        deadline = time.monotonic() + self.timeout_s
        zap = ZapClient(self.api_url, self.api_key, self.transport)
        finished = False
        try:
            self._wait_ready(zap, deadline)
            context_id = self._prepare_session(zap, base, scan_id)
            host = (urlsplit(target.base_url).hostname or "").lower()
            discovery = "import OpenAPI spec" if host in self.target_openapi else "spider + AJAX spider"
            self.commands.append(
                f"ZAP: new session + protect mode, scope ^{base}.*, {discovery}, "
                f"active-scan policy={SCAN_POLICY} (rules {','.join(map(str, ACTIVE_RULES))}) "
                f"strength={self.attack_strength} threads/host={self.threads_per_host}"
            )
            if host in self.target_openapi:
                log.info("zap %s: importing OpenAPI spec for %s (JSON API)", scan_id, host)
                self._import_openapi(zap, host, deadline)
            else:
                log.info("zap %s: spidering %s", scan_id, base)
                self._spider(zap, base, scan_id, deadline)
            log.info("zap %s: active scan", scan_id)
            self._active_scan(zap, base, context_id, deadline)
            alerts = self._alerts(zap, base)
            log.info("zap %s: %d alerts", scan_id, len(alerts))
            finished = True
        finally:
            if not finished:  # don't leave ZAP attacking the target after we give up
                for component, name in (("ascan", "stopAllScans"), ("spider", "stopAllScans"), ("ajaxSpider", "stop")):
                    try:
                        zap.action(component, name)
                    except Exception:  # noqa: BLE001 - best effort cleanup
                        pass
            zap.close()
        return parse_zap_alerts(alerts, scan_id, tool=self.name)

    # --- steps -----------------------------------------------------------------
    def _wait_ready(self, zap: ZapClient, deadline: float) -> None:
        ready_by = min(deadline, time.monotonic() + 180)
        while True:
            try:
                zap.view("core", "version")
                return
            except (httpx.HTTPError, ZapError) as exc:
                if time.monotonic() > ready_by:
                    raise ZapError(f"ZAP API not reachable at {self.api_url}: {exc}") from exc
                time.sleep(self.poll_s)

    def _prepare_session(self, zap: ZapClient, base: str, scan_id: UUID) -> str:
        zap.action("core", "newSession", overwrite=True)
        zap.action("core", "setMode", mode="protect")  # ZAP refuses attacks outside scope
        context = f"scan-{scan_id}"
        context_id = zap.action("context", "newContext", contextName=context)["contextId"]
        zap.action("context", "includeInContext", contextName=context, regex=re.escape(base) + ".*")
        zap.action("context", "setContextInScope", contextName=context, booleanInScope=True)
        for regex in CONTEXT_EXCLUDES:
            zap.action("context", "excludeFromContext", contextName=context, regex=regex)
        for regex in SCAN_EXCLUDES:
            zap.action("ascan", "excludeFromScan", regex=regex)

        try:  # policies outlive sessions; rebuild ours so it always matches ACTIVE_RULES
            zap.action("ascan", "removeScanPolicy", scanPolicyName=SCAN_POLICY)
        except ZapError:
            pass
        zap.action(
            "ascan", "addScanPolicy",
            scanPolicyName=SCAN_POLICY, alertThreshold="MEDIUM", attackStrength=self.attack_strength,
        )
        zap.action("ascan", "disableAllScanners", scanPolicyName=SCAN_POLICY)
        zap.action(
            "ascan", "enableScanners",
            ids=",".join(map(str, ACTIVE_RULES)), scanPolicyName=SCAN_POLICY,
        )
        zap.action("ascan", "setOptionThreadPerHost", Integer=self.threads_per_host)
        zap.action("ascan", "setOptionMaxScanDurationInMins", Integer=self.active_scan_minutes)
        zap.action("ascan", "setOptionMaxRuleDurationInMins", Integer=self.rule_minutes)
        zap.action("core", "accessUrl", url=base + "/")
        return str(context_id)

    def _import_openapi(self, zap: ZapClient, host: str, deadline: float) -> None:
        """Learn a JSON API's endpoints from its OpenAPI spec (no HTML to spider).

        ZAP fetches the spec from the backend, which rewrites `servers` to an absolute URL
        so paths base correctly and path params become fuzzable input vectors. The imported
        endpoints land in the in-scope sites tree, which the active scan then scans.
        """
        zap.action("openapi", "importUrl", url=f"{self.backend_url}/internal/openapi/{host}")
        self._drain_passive(zap, deadline)

    def _spider(self, zap: ZapClient, base: str, scan_id: UUID, deadline: float) -> None:
        context = f"scan-{scan_id}"
        zap.action("spider", "setOptionMaxDuration", Integer=self.spider_minutes)
        spider_id = zap.action(
            "spider", "scan", url=base + "/", contextName=context, recurse=True, subtreeOnly=True
        )["scan"]
        self._poll(lambda: int(zap.view("spider", "status", scanId=spider_id)["status"]) >= 100,
                   deadline, "spider")

        zap.action("ajaxSpider", "setOptionBrowserId", String="firefox-headless")
        zap.action("ajaxSpider", "setOptionMaxDuration", Integer=self.ajax_spider_minutes)
        zap.action("ajaxSpider", "setOptionNumberOfBrowsers", Integer=1)
        zap.action("ajaxSpider", "scan", url=base + "/", contextName=context, subtreeOnly=True)
        self._poll(lambda: zap.view("ajaxSpider", "status")["status"] == "stopped",
                   deadline, "AJAX spider")
        self._drain_passive(zap, deadline)

    def _active_scan(self, zap: ZapClient, base: str, context_id: str, deadline: float) -> None:
        scan = zap.action(
            "ascan", "scan",
            url=base + "/", recurse=True, inScopeOnly=True,
            scanPolicyName=SCAN_POLICY, contextId=context_id,
        )["scan"]
        self._poll(lambda: int(zap.view("ascan", "status", scanId=scan)["status"]) >= 100,
                   deadline, "active scan")
        self._drain_passive(zap, deadline)

    def _drain_passive(self, zap: ZapClient, deadline: float) -> None:
        self._poll(lambda: int(zap.view("pscan", "recordsToScan")["recordsToScan"]) == 0,
                   deadline, "passive scan")

    def _alerts(self, zap: ZapClient, base: str, page: int = 500) -> list[dict[str, Any]]:
        alerts: list[dict[str, Any]] = []
        while True:
            batch = zap.view("core", "alerts", baseurl=base, start=len(alerts), count=page)["alerts"]
            alerts += batch
            if len(batch) < page:
                return alerts

    def _poll(self, done: Callable[[], bool], deadline: float, what: str) -> None:
        while not done():
            if time.monotonic() > deadline:
                raise ZapError(f"ZAP {what} did not finish within {self.timeout_s}s")
            time.sleep(self.poll_s)


def _evidence(alert: dict[str, Any]) -> str:
    parts = [f"{alert.get('alert') or alert.get('name')} [zap {alert.get('pluginId')}]"]
    parts.append(f"{alert.get('method', 'GET')} {alert.get('url')}")
    for label, key in (("param", "param"), ("attack", "attack"), ("evidence", "evidence")):
        if alert.get(key):
            parts.append(f"{label}: {str(alert[key])[:300]}")
    return "; ".join(parts)
