"""FlaskRouteBridge (plain @app.route Flask stack, e.g. Breakable Flask) tests: the pure
decorator parser, methods handling, and that a white-box finding in a single-file app
correlates to CONFIRMED against a matching black-box finding."""

from pathlib import Path
from uuid import uuid4

from app.core.bridges.flask_route import FlaskRouteBridge, parse_flask_routes
from app.core.correlation import CorrelationStatus, correlate
from app.core.findings import Finding, Severity, Source

APP = """
from flask import Flask
app = Flask(__name__)

@app.route('/listservices', methods=['GET'])
def listservices():
    cursor.execute('SELECT * from public_stuff WHERE category = \\'%s\\'' % category)

@app.route('/lookup', methods=['POST', 'GET'])
def lookup():
    popen('nslookup ' + address)

@app.route('/')
def index():
    return 'hi'
"""


def test_parser_handles_methods_and_default_get():
    eps = parse_flask_routes(APP)
    assert "GET /listservices" in eps
    assert "POST /lookup" in eps and "GET /lookup" in eps
    assert "GET /" in eps          # no methods= -> defaults to GET
    assert all(e.split(" ", 1)[0] in {"GET", "POST"} for e in eps)


def test_parser_ignores_non_route_decorators_and_bad_syntax():
    assert parse_flask_routes("@app.before_request\ndef x():\n    pass\n") == []
    assert parse_flask_routes("def broken(:\n") == []   # SyntaxError -> []


def test_single_file_app_maps_to_all_its_endpoints(tmp_path: Path):
    (tmp_path / "main.py").write_text(APP, encoding="utf-8")
    bridge = FlaskRouteBridge(tmp_path)
    eps = bridge.endpoints_for("main.py")
    assert "GET /listservices" in eps and "POST /lookup" in eps
    assert bridge.endpoints_for("other.py") == []


def test_whitebox_sqli_confirms_against_blackbox(tmp_path: Path):
    (tmp_path / "main.py").write_text(APP, encoding="utf-8")
    bridge = FlaskRouteBridge(tmp_path)
    scan = uuid4()
    bb = Finding(scan_id=scan, tool="zap", source=Source.BLACKBOX, type="sqli",
                 severity=Severity.HIGH, confidence=0.3, endpoint="GET /listservices", http_param="category")
    wb = Finding(scan_id=scan, tool="bandit", source=Source.WHITEBOX, type="sqli",
                 severity=Severity.HIGH, confidence=0.7, file_path="main.py", line_no=6)
    cors = correlate(scan, [bb, wb], bridge)
    sqli = [c for c in cors if c.type == "sqli"]
    assert len(sqli) == 1
    assert sqli[0].status == CorrelationStatus.CONFIRMED
