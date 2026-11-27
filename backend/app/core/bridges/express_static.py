"""Bridge A — StaticRouteBridge: parse Express route registration (Juice Shop).

Juice Shop registers routes in `server.ts` like:

    const search = require('./routes/search')      // or: import search from './routes/search'
    app.get('/rest/products/search', search())

so a route-handler symbol (`search`) is imported from a `routes/...` file and used in an
`app.<method>(<path>, ... <symbol>() ...)` call. This parser links the two to build a
`routes/<name>.ts` -> ["GET /rest/products/search", ...] map. Source files that are never
registered as a route handler (e.g. the challenge snippets in `data/static/codefixes/`)
map to nothing, so the engine treats their findings as whitebox_only.

This is one framework-specific bridge; other stacks (Flask, Spring, ...) need their own.
Known limitation: `app.use(...)` mounts and Express `:param` routes are not bridged
(a static parser can't resolve a concrete runtime path) — that is what the future
coverage bridge (C) is for.
"""

import logging
import re
from collections import defaultdict
from pathlib import Path

from app.core.bridges.base import Bridge
from app.core.endpoints import normalize_endpoint

log = logging.getLogger(__name__)

_METHODS = "get|post|put|delete|patch"
# `const|let|var X = require('path')`  and  `import X from 'path'`
_REQUIRE_DEFAULT = re.compile(r"""(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)""")
_IMPORT_DEFAULT = re.compile(r"""import\s+(\w+)\s+from\s+['"]([^'"]+)['"]""")
# destructured: `const { a, b as c } = require('path')` / `import { a, b } from 'path'`
_REQUIRE_DESTRUCT = re.compile(r"""(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)""")
_IMPORT_DESTRUCT = re.compile(r"""import\s*\{([^}]+)\}\s*from\s*['"]([^'"]+)['"]""")
# one route registration (per line): app.get('/x', ...)  or  app.get(['/x','/y'], ...)
_REGISTER = re.compile(rf"""\bapp\.({_METHODS})\(\s*(\[[^\]]*\]|['"][^'"]+['"])\s*,(.*)""")
_QUOTED = re.compile(r"""['"]([^'"]+)['"]""")


def _module_to_file(module_path: str) -> str | None:
    """'./routes/login' -> 'routes/login.ts'. None if not a routes/ module."""
    if "routes/" not in module_path:
        return None
    rel = module_path.lstrip("./")
    return rel if rel.endswith((".ts", ".js")) else rel + ".ts"


def _symbol_to_file(source: str) -> dict[str, str]:
    """Map each imported route-handler symbol to its repo-relative source file."""
    mapping: dict[str, str] = {}
    for rx in (_REQUIRE_DEFAULT, _IMPORT_DEFAULT):
        for sym, path in rx.findall(source):
            file = _module_to_file(path)
            if file:
                mapping[sym] = file
    for rx in (_REQUIRE_DESTRUCT, _IMPORT_DESTRUCT):
        for names, path in rx.findall(source):
            file = _module_to_file(path)
            if not file:
                continue
            for name in names.split(","):
                local = name.strip().split(" as ")[-1].strip()  # `a as b` -> b
                if local:
                    mapping[local] = file
    return mapping


def parse_express_routes(source: str) -> dict[str, list[str]]:
    """Pure: an Express server source -> {repo-relative file: [normalised endpoints]}."""
    symbol_to_file = _symbol_to_file(source)
    symbol_res = {sym: re.compile(rf"\b{re.escape(sym)}\b") for sym in symbol_to_file}
    file_to_eps: dict[str, set[str]] = defaultdict(set)

    for line in source.splitlines():
        m = _REGISTER.match(line.strip())
        if not m:
            continue
        method, path_spec, args = m.group(1), m.group(2), m.group(3)
        paths = _QUOTED.findall(path_spec)
        for sym, file in symbol_to_file.items():
            if symbol_res[sym].search(args):
                for path in paths:
                    file_to_eps[file].add(normalize_endpoint(method, path))
    return {file: sorted(eps) for file, eps in file_to_eps.items()}


class StaticRouteBridge(Bridge):
    name = "express_static"

    def __init__(self, source_dir: Path | str, server_files: tuple[str, ...] = ("server.ts", "app.ts")) -> None:
        self.source_dir = Path(source_dir)
        self._map: dict[str, list[str]] = {}
        for candidate in server_files:
            path = self.source_dir / candidate
            if path.is_file():
                self._map = parse_express_routes(path.read_text(encoding="utf-8"))
                log.info("express bridge: %s route files mapped from %s", len(self._map), candidate)
                break
        else:
            log.warning("express bridge: no server file found under %s", self.source_dir)

    def endpoints_for(self, file_path: str) -> list[str]:
        return list(self._map.get(file_path, []))
