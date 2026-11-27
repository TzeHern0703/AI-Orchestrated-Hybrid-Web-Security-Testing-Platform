"""Bridge for Python/Flask-connexion targets (VAmPI) — a static OpenAPI route bridge.

VAmPI doesn't use Flask @route decorators; it's connexion-driven: `openapi_specs/openapi3.yml`
maps each path+method to an `operationId` like `api_views.users.get_by_username`, i.e. the
function `get_by_username` in `api_views/users.py`. So, statically:

- operationId -> the VIEW file that serves an endpoint.
- the view's SQLi actually lives in a MODEL it imports (`models/user_model.py`), so we also
  follow the view's local imports and map those files to the same endpoints (otherwise the
  white-box finding in the model would never correlate).
- endpoints carry path params (`/users/v1/{username}`), but black-box tools report concrete
  paths (`/users/v1/name1`), so `templatize_endpoint` rewrites a concrete endpoint back to
  its OpenAPI template (done in the correlation stage; the engine is unchanged).

Same pluggable `Bridge` interface as the Express/coverage bridges.
"""

import ast
import logging
import re
from collections import defaultdict
from pathlib import Path

import yaml

from app.core.bridges.base import Bridge
from app.core.endpoints import normalize_endpoint

log = logging.getLogger(__name__)

_METHODS = {"get", "post", "put", "delete", "patch"}


def _operation_file(operation_id: str) -> str:
    """'api_views.users.get_by_username' -> 'api_views/users.py'."""
    module = operation_id.rsplit(".", 1)[0]  # drop the function name
    return module.replace(".", "/") + ".py"


def _local_imports(file_abs: Path, source_root: Path) -> list[str]:
    """Repo-relative files imported by `file_abs` that exist in the source tree."""
    try:
        tree = ast.parse(file_abs.read_text(encoding="utf-8"))
    except (OSError, SyntaxError):
        return []
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
        elif isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
    files: list[str] = []
    for module in modules:
        rel = module.replace(".", "/")
        for candidate in (rel + ".py", rel + "/__init__.py"):
            if (source_root / candidate).is_file():
                files.append(candidate)
                break
    return files


def parse_flask_openapi_routes(spec: dict, source_root: Path) -> tuple[dict[str, list[str]], list[str]]:
    """OpenAPI spec + source root -> ({repo-relative file: [endpoints]}, [path templates])."""
    file_to_eps: dict[str, set[str]] = defaultdict(set)
    templates: set[str] = set()
    for path, methods in (spec.get("paths") or {}).items():
        if not isinstance(methods, dict):
            continue
        for method, operation in methods.items():
            if method.lower() not in _METHODS or not isinstance(operation, dict):
                continue
            operation_id = operation.get("operationId")
            if not operation_id:
                continue
            endpoint = normalize_endpoint(method, path)
            templates.add(endpoint)
            view_file = _operation_file(operation_id)
            if not (source_root / view_file).is_file():
                continue
            file_to_eps[view_file].add(endpoint)
            for imported in _local_imports(source_root / view_file, source_root):
                file_to_eps[imported].add(endpoint)  # the model the view calls serves it too
    return {f: sorted(eps) for f, eps in file_to_eps.items()}, sorted(templates)


def _template_regex(template: str) -> re.Pattern:
    """'GET /users/v1/{username}' -> regex matching 'GET /users/v1/<anything-no-slash>'."""
    method, _, path = template.partition(" ")
    segs = [r"[^/]+" if s.startswith("{") and s.endswith("}") else re.escape(s) for s in path.split("/")]
    return re.compile("^" + re.escape(method) + " " + "/".join(segs) + "$")


class FlaskOpenAPIBridge(Bridge):
    name = "flask_openapi"

    def __init__(self, source_dir: Path | str, spec_rel: str = "openapi_specs/openapi3.yml") -> None:
        self.source_dir = Path(source_dir)
        self._map: dict[str, list[str]] = {}
        self._templates: set[str] = set()
        self._param_matchers: list[tuple[re.Pattern, str]] = []
        spec_file = self.source_dir / spec_rel
        if spec_file.is_file():
            spec = yaml.safe_load(spec_file.read_text(encoding="utf-8")) or {}
            self._map, templates = parse_flask_openapi_routes(spec, self.source_dir)
            self._templates = set(templates)
            self._param_matchers = [(_template_regex(t), t) for t in templates if "{" in t]
            log.info("flask bridge: %s source files mapped, %s path templates", len(self._map), len(templates))
        else:
            log.warning("flask bridge: no OpenAPI spec at %s", spec_file)

    def endpoints_for(self, file_path: str) -> list[str]:
        return list(self._map.get(file_path, []))

    def templatize_endpoint(self, endpoint: str) -> str:
        if endpoint in self._templates:  # already a known fixed/templated endpoint (e.g. /_debug)
            return endpoint
        for regex, template in self._param_matchers:
            if regex.match(endpoint):
                return template
        return endpoint
