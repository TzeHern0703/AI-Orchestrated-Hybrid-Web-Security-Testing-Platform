"""A-vs-C comparison tests: per-bridge correlations -> agreements / disagreements."""

from uuid import uuid4

from app.core.bridge_compare import confirmed_tuples, summarize_comparison
from app.core.correlation import Correlation, CorrelationStatus

SID = uuid4()


def _confirmed(type_, endpoint, file_path):
    return Correlation(scan_id=SID, type=type_, status=CorrelationStatus.CONFIRMED,
                       confidence=0.95, endpoint=endpoint, file_path=file_path)


def _other():
    return Correlation(scan_id=SID, type="xss", status=CorrelationStatus.WHITEBOX_ONLY,
                       confidence=0.3, file_path="routes/x.ts")


def test_confirmed_tuples_ignores_non_confirmed():
    corrs = [_confirmed("sqli", "GET /s", "routes/search.ts"), _other()]
    assert confirmed_tuples(corrs) == {("sqli", "GET /s", "routes/search.ts")}


def test_agreement_when_both_bridges_confirm_the_same_pairs():
    a = [_confirmed("sqli", "POST /rest/user/login", "routes/login.ts"),
         _confirmed("sqli", "GET /rest/products/search", "routes/search.ts")]
    c = [_confirmed("sqli", "POST /rest/user/login", "routes/login.ts"),
         _confirmed("sqli", "GET /rest/products/search", "routes/search.ts")]
    out = summarize_comparison(
        {"express_static": a, "coverage": c},
        {"express_static": {"build_ms": 2.0, "correlate_ms": 1.0},
         "coverage": {"build_ms": 540.0, "correlate_ms": 1.0}},
    )
    assert out["primary"] == "express_static"
    assert len(out["agreements"]) == 2
    assert out["disagreements"] == {"express_static": [], "coverage": []}
    assert out["bridges"]["express_static"]["confirmed_count"] == 2
    assert out["bridges"]["coverage"]["timing_ms"]["build_ms"] == 540.0  # C is costlier (probing)


def test_disagreement_is_attributed_to_the_bridge():
    a = [_confirmed("sqli", "GET /a", "routes/a.ts")]
    c = [_confirmed("sqli", "GET /a", "routes/a.ts"),
         _confirmed("sqli", "GET /b", "routes/b.ts")]  # only C confirms /b
    out = summarize_comparison({"express_static": a, "coverage": c}, {})
    assert out["agreements"] == [["sqli", "GET /a", "routes/a.ts"]]
    assert out["disagreements"]["coverage"] == [["sqli", "GET /b", "routes/b.ts"]]
    assert out["disagreements"]["express_static"] == []


def test_single_bridge_has_no_disagreements():
    out = summarize_comparison({"express_static": [_confirmed("sqli", "GET /a", "routes/a.ts")]}, {})
    assert out["agreements"] == [["sqli", "GET /a", "routes/a.ts"]]
    assert out["disagreements"] == {"express_static": []}
