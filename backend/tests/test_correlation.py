"""Correlation engine tests: mocked findings + a fake bridge -> confirmed /
blackbox_only / whitebox_only with explainable confidence."""

from uuid import uuid4

from app.core.bridges.base import Bridge
from app.core.correlation import CorrelationStatus, correlate
from app.core.findings import Finding, Severity, Source

SID = uuid4()


class FakeBridge(Bridge):
    name = "fake"

    def __init__(self, mapping):
        self.mapping = mapping

    def endpoints_for(self, file_path):
        return self.mapping.get(file_path, [])


def _bb(type_, endpoint, tool="zap", conf=0.3, param=None):
    return Finding(scan_id=SID, type=type_, source=Source.BLACKBOX, tool=tool,
                   endpoint=endpoint, http_param=param, severity=Severity.HIGH, confidence=conf)


def _wb(type_, file_path, line=1, tool="semgrep"):
    return Finding(scan_id=SID, type=type_, source=Source.WHITEBOX, tool=tool,
                   file_path=file_path, line_no=line, severity=Severity.HIGH, confidence=0.7)


def _recon():
    return Finding(scan_id=SID, type="open_port", source=Source.BLACKBOX, tool="nmap",
                   service="juiceshop:3000/tcp http", severity=Severity.INFO, confidence=0.5)


BRIDGE = FakeBridge({"routes/login.ts": ["POST /rest/user/login"],
                     "routes/search.ts": ["GET /rest/products/search"]})


def test_confirmed_links_both_sides_and_scores_by_proof():
    login_zap = _bb("sqli", "POST /rest/user/login", tool="zap", conf=0.3, param="email")
    login_sqlmap = _bb("sqli", "POST /rest/user/login", tool="sqlmap", conf=0.9, param="email")
    login_src = _wb("sqli", "routes/login.ts", line=36)

    (corr,) = correlate(SID, [login_zap, login_sqlmap, login_src], BRIDGE)

    assert corr.status is CorrelationStatus.CONFIRMED
    assert corr.type == "sqli" and corr.endpoint == "POST /rest/user/login"
    assert corr.file_path == "routes/login.ts" and corr.line_no == 36 and corr.http_param == "email"
    assert corr.confidence == 0.95 and "sqlmap" in corr.rationale  # proven exploit
    assert set(corr.finding_ids) == {login_zap.id, login_sqlmap.id, login_src.id}


def test_confirmed_detector_only_is_lower():
    bb = _bb("xss", "GET /x", tool="zap", conf=0.5)
    wb = _wb("xss", "routes/x.ts")
    (corr,) = correlate(SID, [bb, wb], FakeBridge({"routes/x.ts": ["GET /x"]}))
    assert corr.status is CorrelationStatus.CONFIRMED and corr.confidence == 0.85


def test_whitebox_only_for_source_with_no_served_endpoint():
    codefix = _wb("sqli", "data/static/codefixes/unionSqlInjectionChallenge_1.ts", line=6)
    (corr,) = correlate(SID, [codefix], BRIDGE)
    assert corr.status is CorrelationStatus.WHITEBOX_ONLY
    assert corr.confidence == 0.30 and corr.file_path.endswith("unionSqlInjectionChallenge_1.ts")
    assert corr.finding_ids == [codefix.id]


def test_blackbox_only_scoring():
    header = _bb("missing_security_header", "GET /", tool="zap", conf=0.5)
    weak = _bb("info_disclosure", "GET /y", tool="nuclei", conf=0.3)
    confirmed_exploit = _bb("sqli", "GET /z", tool="sqlmap", conf=0.9)  # no source -> blackbox_only
    out = {c.endpoint: c for c in correlate(SID, [header, weak, confirmed_exploit], BRIDGE)}

    assert all(c.status is CorrelationStatus.BLACKBOX_ONLY for c in out.values())
    assert out["GET /"].confidence == 0.50
    assert out["GET /y"].confidence == 0.40
    assert out["GET /z"].confidence == 0.70 and "sqlmap" in out["GET /z"].rationale


def test_recon_findings_are_excluded_from_correlation():
    out = correlate(SID, [_recon(), _bb("sqli", "GET /a")], BRIDGE)
    assert all(c.type != "open_port" for c in out)
    assert {c.status for c in out} == {CorrelationStatus.BLACKBOX_ONLY}  # the sqli, no source


def test_unclassified_fallback_is_excluded_from_correlation():
    # Two findings sharing ONLY the `unclassified` fallback type must not be "confirmed":
    # the fallback means "no tool could classify this", so a shared endpoint is not evidence
    # of the same vulnerability. This was the sole false-confirmation on vampi/breakableflask
    # (a weak-JWT Bandit finding + an unlabeled login alert). Excluded like the recon types.
    bb = _bb("unclassified", "POST /user/login", tool="zap", conf=0.3)
    wb = _wb("unclassified", "config.py", line=13)
    out = correlate(SID, [bb, wb], FakeBridge({"config.py": ["POST /user/login"]}))
    assert out == []  # no confirmed, and not blackbox_only/whitebox_only either


def test_full_mix_counts_show_fp_reduction():
    # 1 confirmed sqli (search) + 4 whitebox-only sqli (codefixes) + 1 blackbox-only header
    findings = [
        _bb("sqli", "GET /rest/products/search", tool="sqlmap", conf=0.9, param="q"),
        _wb("sqli", "routes/search.ts", line=23),
        *[_wb("sqli", f"data/static/codefixes/fix_{i}.ts", line=i) for i in range(1, 5)],
        _bb("missing_security_header", "GET /", conf=0.5),
    ]
    corrs = correlate(SID, findings, BRIDGE)
    counts = {}
    for c in corrs:
        counts[c.status] = counts.get(c.status, 0) + 1
    assert counts[CorrelationStatus.CONFIRMED] == 1
    assert counts[CorrelationStatus.WHITEBOX_ONLY] == 4  # the codefixes = static-only, lower confidence
    assert counts[CorrelationStatus.BLACKBOX_ONLY] == 1
