"""CoverageBridge (bridge C) tests. No live app: a saved coverage sample (raw file URLs
per probed endpoint) drives a fake prober, so the map-building + path normalisation +
endpoints_for inversion are tested offline."""

import json
from pathlib import Path

import pytest

from app.core.bridges.coverage import CoverageBridge, normalize_coverage_path

FIXTURE = Path(__file__).parent / "fixtures" / "coverage_juiceshop.json"


@pytest.fixture(scope="module")
def sample():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def bridge(sample):
    def fake_prober(method, path):
        return sample.get(f"{method} {path}", [])
    return CoverageBridge(list(sample.keys()), prober=fake_prober)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("file:///juice-shop/build/routes/login.js", "routes/login.ts"),
        ("file:///juice-shop/build/server.js", "server.ts"),
        ("/juice-shop/build/routes/search.js", "routes/search.ts"),
        ("file:///juice-shop/node_modules/express/lib/router/index.js", None),  # deps dropped
        ("node:internal/modules/cjs/loader", None),  # node internals dropped
        ("", None),
    ],
)
def test_normalize_coverage_path(url, expected):
    assert normalize_coverage_path(url) == expected


def test_known_pairs_resolve_under_coverage(bridge):
    # the same pairs bridge A resolves, now by observed execution
    assert bridge.endpoints_for("routes/login.ts") == ["POST /rest/user/login"]
    assert bridge.endpoints_for("routes/search.ts") == ["GET /rest/products/search"]


def test_inversion_handles_shared_files(bridge):
    # server.js runs for every probe -> maps to all probed endpoints
    assert bridge.endpoints_for("server.ts") == [
        "GET /rest/products/1/reviews",
        "GET /rest/products/search",
        "POST /rest/user/login",
    ]


def test_dependency_and_unexecuted_files_map_to_nothing(bridge):
    assert bridge.endpoints_for("node_modules/express/lib/router/index.js") == []
    # a source file never executed by any probe (e.g. a codefix snippet) has no endpoints
    assert bridge.endpoints_for("data/static/codefixes/unionSqlInjectionChallenge_1.ts") == []
