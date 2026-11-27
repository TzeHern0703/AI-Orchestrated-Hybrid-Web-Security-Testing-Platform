"""HydraWrapper tests. No network, no real hydra: parsing runs on saved hydra output;
the no-auth-config no-op and the scope guard are checked without running anything."""

from pathlib import Path
from uuid import uuid4

import pytest

from app.core import config
from app.core.findings import Severity, Source
from app.core.safety import OutOfScopeError
from app.tools import hydra as hydra_mod
from app.tools.base import Target
from app.tools.hydra import HydraWrapper, build_module, parse_hydra_output

FIXTURES = Path(__file__).parent / "fixtures"
LAB = Target(base_url="http://juiceshop:3000")
ENDPOINT = "POST /rest/user/login"

AUTH = {"method": "POST", "path": "/rest/user/login", "user_field": "email",
        "pass_field": "password", "json": True, "failure": "Invalid email or password"}


# --- parsing (saved hydra output) -------------------------------------------------
def test_crack_becomes_a_weak_credentials_finding():
    out = (FIXTURES / "hydra_crack.txt").read_text(encoding="utf-8")
    (f,) = parse_hydra_output(out, ENDPOINT, uuid4())
    assert f.type == "weak_credentials" and f.source is Source.BLACKBOX and f.tool == "hydra"
    assert f.endpoint == ENDPOINT and f.http_param is None and f.file_path is None
    assert f.severity is Severity.HIGH and f.confidence == 0.9
    assert "admin@juice-sh.op:admin123" in f.evidence
    assert f.raw["user"] == "admin@juice-sh.op" and f.raw["password"] == "admin123"


def test_no_crack_yields_no_finding():
    out = (FIXTURES / "hydra_nocrack.txt").read_text(encoding="utf-8")
    assert parse_hydra_output(out, ENDPOINT, uuid4()) == []


# --- module string (the fiddly JSON login) ----------------------------------------
def test_build_module_for_json_login_escapes_colons():
    module = build_module(AUTH)
    assert module.startswith("/rest/user/login:")
    assert "^USER^" in module and "^PASS^" in module
    assert r"\:" in module  # colons inside the JSON body / header are escaped
    assert "Invalid email or password" in module  # bare failure condition (no F= prefix)
    assert r"H=Content-Type\: application/json" in module


def test_build_module_for_form_login_has_no_json_header():
    module = build_module({**AUTH, "json": False})
    assert module == "/rest/user/login:email=^USER^&password=^PASS^:Invalid email or password"
    assert "application/json" not in module


# --- no-op + scope guard ----------------------------------------------------------
def test_no_auth_config_is_a_clean_noop(monkeypatch):
    settings = config.Settings(target_auth={})  # juiceshop no longer has auth config
    monkeypatch.setattr(hydra_mod, "get_settings", lambda: settings)
    called = []
    monkeypatch.setattr(hydra_mod, "run_hydra", lambda *a, **k: called.append(1) or "")

    assert HydraWrapper().run(LAB, uuid4()) == []
    assert called == []  # hydra never invoked


def test_scope_guard_refuses_non_lab_target(monkeypatch):
    called = []
    monkeypatch.setattr(hydra_mod, "run_hydra", lambda *a, **k: called.append(1) or "")
    with pytest.raises(OutOfScopeError):
        HydraWrapper().run(Target(base_url="http://example.com"), uuid4())
    assert called == []  # refused before hydra runs
