"""Bridge for plain Flask apps that declare routes with @app.route decorators (Breakable Flask).

Unlike VAmPI (connexion-driven, routes in an OpenAPI spec), many Flask apps declare routes
inline on the view function:

    @app.route('/listservices', methods=['GET'])
    def listservices(): ...

This bridge parses those decorators with `ast` and maps each SOURCE FILE to the endpoints the
routes it defines serve. For a single-file app (`main.py`) every route lives in that one file,
so the file maps to all of them; the correlation engine still joins on type + endpoint, so a
white-box finding is confirmed only where a same-type black-box finding sits at a shared
endpoint.

Same pluggable `Bridge` interface as the Express / coverage / OpenAPI bridges — the engine is
unchanged (this is the 4th bridge implementation behind it).

Known limitation: routes map at FILE granularity, so a single-file app OVER-MAPS — a white-box
finding is offered at every endpoint that file serves. Line-level precision would need the
engine to pass finding line numbers to the bridge, which it deliberately does not. In practice
each vuln type sits at one endpoint, so per-type confirmation stays correct.
"""

import ast
import logging
from pathlib import Path

from app.core.bridges.base import Bridge
from app.core.endpoints import normalize_endpoint

log = logging.getLogger(__name__)

_METHODS = {"get", "post", "put", "delete", "patch"}
_DEFAULT_METHODS = ("GET",)


def _route_decorator_endpoints(decorator: ast.expr) -> list[tuple[str, str]]:
    """A decorator node -> [(METHOD, path), ...] if it is an `@<x>.route(path, methods=[...])`."""
    if not isinstance(decorator, ast.Call):
        return []
    func = decorator.func
    is_route = (isinstance(func, ast.Attribute) and func.attr == "route") or \
               (isinstance(func, ast.Name) and func.id == "route")
    if not is_route or not decorator.args:
        return []
    path_node = decorator.args[0]
    if not (isinstance(path_node, ast.Constant) and isinstance(path_node.value, str)):
        return []
    path = path_node.value
    methods: list[str] = []
    for kw in decorator.keywords:
        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
            methods += [e.value for e in kw.value.elts
                        if isinstance(e, ast.Constant) and isinstance(e.value, str)]
    methods = methods or list(_DEFAULT_METHODS)
    return [(m, path) for m in methods if m.lower() in _METHODS]


def parse_flask_routes(source: str) -> list[str]:
    """Pure: Flask source -> sorted normalised endpoints its @route decorators declare."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    eps: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                for method, path in _route_decorator_endpoints(dec):
                    eps.add(normalize_endpoint(method, path))
    return sorted(eps)


class FlaskRouteBridge(Bridge):
    name = "flask_decorator"

    def __init__(self, source_dir: Path | str) -> None:
        self.source_dir = Path(source_dir)
        self._map: dict[str, list[str]] = {}
        for py in sorted(self.source_dir.rglob("*.py")):
            try:
                eps = parse_flask_routes(py.read_text(encoding="utf-8"))
            except OSError:
                continue
            if eps:
                self._map[py.relative_to(self.source_dir).as_posix()] = eps
        log.info("flask-route bridge: %s source file(s) with routes under %s",
                 len(self._map), self.source_dir)

    def endpoints_for(self, file_path: str) -> list[str]:
        return list(self._map.get(file_path, []))
