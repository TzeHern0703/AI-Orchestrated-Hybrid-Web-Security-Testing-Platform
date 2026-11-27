"""ZapWrapper tests. No network and no real ZAP: parsing runs on saved, untouched
ZAP alerts from the lab Juice Shop (tests/fixtures), and the API-driving logic
runs against a fake ZAP (httpx.MockTransport)."""

import json
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

from app.core.findings import Source
from app.core.safety import OutOfScopeError
from app.core.taxonomy import FALLBACK_TYPE
from app.tools.base import Target
from app.tools.zap import ACTIVE_RULES, SCAN_POLICY, ZapError, ZapWrapper, classify, parse_zap_alerts

FIXTURE = Path(__file__).parent / "fixtures" / "zap_juiceshop_alerts.json"
LAB = Target(base_url="http://juiceshop:3000")


@pytest.fixture(scope="module")
def alerts():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def findings(alerts):
    return parse_zap_alerts(alerts, uuid4())


# --- parsing (saved real alerts) ------------------------------------------------
def test_findings_are_blackbox_with_normalised_endpoints(findings):
    assert findings
    for f in findings:
        assert f.source is Source.BLACKBOX and f.tool == "zap"
        assert f.file_path is None and f.line_no is None  # never white-box locators
        method, _, path = f.endpoint.partition(" ")
        assert method.isupper() and path.startswith("/")
        assert "juiceshop" not in f.endpoint and "?" not in f.endpoint


def test_raw_is_an_untouched_alert(alerts, findings):
    by_id = {a["id"]: a for a in alerts}
    assert all(f.raw == by_id[f.raw["id"]] for f in findings)


def test_duplicate_alerts_collapse_after_normalisation(alerts, findings):
    keys = [(f.raw["pluginId"], f.endpoint, f.http_param) for f in findings]
    assert len(keys) == len(set(keys))
    assert len(findings) <= len(alerts)


def test_real_juiceshop_sqli_with_param_locators(findings):
    sqli = {(f.endpoint, f.http_param) for f in findings if f.type == "sqli"}
    assert sqli == {("POST /rest/user/login", "email"), ("GET /rest/products/search", "q")}
    assert all(f.severity.value == "high" for f in findings if f.type == "sqli")


def test_passive_alerts_on_static_assets_are_dropped(alerts, findings):
    static_passive = [
        a for a in alerts
        if not a.get("inputVector") and a["url"].split("?")[0].endswith((".js", ".css", ".svg", ".ico", ".png", ".jpg"))
    ]
    assert static_passive  # the fixture does contain them...
    kept_ids = {f.raw["id"] for f in findings}
    assert not kept_ids & {a["id"] for a in static_passive}  # ...and none become findings


def test_injection_findings_have_param_locators(findings):
    injection = [f for f in findings if f.type in {"sqli", "xss"}]
    assert injection, "expected ZAP to report sqli/xss on Juice Shop"
    assert any(f.http_param for f in injection)
    # http_param only comes from active-scan alerts (inputVector set), never from
    # passive ones where `param` is e.g. a response header name
    for f in findings:
        if f.http_param:
            assert f.raw.get("inputVector")


def test_passive_header_alerts_have_no_http_param(findings):
    headers = [f for f in findings if f.type == "missing_security_header"]
    assert headers and all(f.http_param is None for f in headers)


@pytest.mark.parametrize(
    ("alert", "expected"),
    [
        ({"pluginId": "40018", "cweid": "89"}, "sqli"),
        ({"pluginId": "40012", "cweid": "79"}, "xss"),
        ({"pluginId": "6", "cweid": "22"}, "path_traversal"),
        ({"pluginId": "10038", "cweid": "693"}, "missing_security_header"),
        ({"pluginId": "99999", "cweid": "89"}, "sqli"),  # unknown plugin -> CWE
        ({"pluginId": "99999", "cweid": "200"}, "info_disclosure"),  # generic CWE last
        ({"pluginId": "99999", "cweid": "-1"}, FALLBACK_TYPE),
        ({}, FALLBACK_TYPE),
    ],
)
def test_classify(alert, expected):
    assert classify(alert) == expected


def test_risk_and_confidence_mapping():
    (f,) = parse_zap_alerts(
        [{"id": "1", "pluginId": "40018", "cweid": "89", "risk": "High", "confidence": "Medium",
          "method": "POST", "url": "http://juiceshop:3000/rest/user/login", "param": "email",
          "inputVector": "json", "attack": "'", "alert": "SQL Injection"}],
        uuid4(),
    )
    assert (f.type, f.severity.value, f.confidence) == ("sqli", "high", 0.5)
    assert (f.endpoint, f.http_param) == ("POST /rest/user/login", "email")
    assert "attack: '" in f.evidence


# --- driving ZAP (fake API) --------------------------------------------------------
class FakeZap:
    def __init__(self, alerts, fail_on=None):
        self.calls: list[tuple[str, dict[str, str]]] = []
        self.alerts, self.fail_on = alerts, fail_on

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/JSON/").rstrip("/")
        params = dict(request.url.params)
        self.calls.append((path, params))
        assert request.headers["X-ZAP-API-Key"] == "test-key"
        if path == self.fail_on:
            return httpx.Response(500, text="boom")
        replies = {
            "core/view/version": {"version": "2.17.0"},
            "context/action/newContext": {"contextId": "7"},
            "spider/action/scan": {"scan": "1"},
            "spider/view/status": {"status": "100"},
            "ajaxSpider/view/status": {"status": "stopped"},
            "pscan/view/recordsToScan": {"recordsToScan": "0"},
            "ascan/action/scan": {"scan": "2"},
            "ascan/view/status": {"status": "100"},
            "core/view/alerts": {"alerts": self.alerts if params.get("start") == "0" else []},
        }
        if path == "ascan/action/removeScanPolicy":  # first run: policy doesn't exist yet
            return httpx.Response(400, json={"code": "does_not_exist"})
        return httpx.Response(200, json=replies.get(path, {"Result": "OK"}))

    def paths(self):
        return [p for p, _ in self.calls]

    def params(self, path):
        return next(p for c, p in self.calls if c == path)


@pytest.fixture
def zap_settings(monkeypatch):
    from app.core import config

    settings = config.Settings(zap_api_url="http://zap:8080", zap_api_key="test-key")
    monkeypatch.setattr("app.tools.zap.get_settings", lambda: settings)


def test_run_drives_zap_safely_and_parses_alerts(zap_settings, alerts):
    fake = FakeZap(alerts)
    findings = ZapWrapper(poll_s=0, transport=httpx.MockTransport(fake)).run(LAB, uuid4())

    assert len(findings) == len(parse_zap_alerts(alerts, uuid4()))
    paths = fake.paths()
    # fresh session + protect mode + scope are set up before anything touches the target
    first_spider = paths.index("spider/action/scan")
    for setup in ("core/action/newSession", "core/action/setMode", "context/action/includeInContext"):
        assert paths.index(setup) < first_spider
    assert fake.params("core/action/setMode")["mode"] == "protect"
    assert fake.params("context/action/includeInContext")["regex"] == r"http://juiceshop:3000.*"
    assert paths.index("context/action/excludeFromContext") < first_spider  # stack-trace URLs
    # spiders before the active scan, which is scope-limited and uses our policy
    assert paths.index("ajaxSpider/action/scan") < paths.index("ascan/action/scan")
    ascan = fake.params("ascan/action/scan")
    assert (ascan["inScopeOnly"], ascan["scanPolicyName"], ascan["contextId"]) == ("true", SCAN_POLICY, "7")
    enabled = set(fake.params("ascan/action/enableScanners")["ids"].split(","))
    assert enabled == {str(i) for i in ACTIVE_RULES} and "40044" not in enabled  # no Billion Laughs
    assert fake.params("ascan/action/setOptionThreadPerHost")["Integer"] == "2"


def test_failure_mid_scan_stops_zap_and_raises(zap_settings, alerts):
    fake = FakeZap(alerts, fail_on="ascan/view/status")
    with pytest.raises(ZapError, match="boom"):
        ZapWrapper(poll_s=0, transport=httpx.MockTransport(fake)).run(LAB, uuid4())
    assert "ascan/action/stopAllScans" in fake.paths()


@pytest.mark.parametrize("url", ["http://example.com", "http://zap:8080", "http://juiceshop.evil.com"])
def test_scope_guard_refuses_non_lab_target_before_contacting_zap(zap_settings, alerts, url):
    fake = FakeZap(alerts)
    with pytest.raises(OutOfScopeError):
        ZapWrapper(poll_s=0, transport=httpx.MockTransport(fake)).run(Target(base_url=url), uuid4())
    assert fake.calls == []  # ZAP was never contacted
