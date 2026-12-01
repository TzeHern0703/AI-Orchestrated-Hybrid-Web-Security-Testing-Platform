"""Bridge registry + per-target selection (configuration, like TARGET_SOURCES).

`TARGET_BRIDGES` maps a target to one or more bridge names (`a+b`); `build_bridges`
instantiates each (timing it) over the target's source dir / black-box endpoints. A
bridge that can't be built (no source, coverage app down, ...) is omitted, not fatal.
The FIRST that builds is the primary whose correlations are persisted; all built bridges
feed the A-vs-C comparison. The correlation engine never changes — only bridges plug in.
"""

import logging
import time
from pathlib import Path

from app.core.bridges.base import Bridge
from app.core.bridges.coverage import CoverageBridge
from app.core.bridges.express_static import StaticRouteBridge
from app.core.bridges.flask_openapi import FlaskOpenAPIBridge
from app.core.bridges.flask_route import FlaskRouteBridge
from app.core.config import get_settings

log = logging.getLogger(__name__)


def build_bridge(name: str, *, source_dir: Path | None, endpoints: list[str]) -> Bridge | None:
    if name == "express_static":
        return StaticRouteBridge(source_dir) if source_dir is not None else None
    if name == "flask_openapi":
        return FlaskOpenAPIBridge(source_dir) if source_dir is not None else None
    if name == "flask_decorator":
        return FlaskRouteBridge(source_dir) if source_dir is not None else None
    if name == "coverage":
        s = get_settings()
        return CoverageBridge(endpoints, app_url=s.coverage_app_url,
                              control_url=s.coverage_control_url, timeout_s=s.coverage_probe_timeout_s)
    log.warning("unknown bridge %r", name)
    return None


def build_bridges(target: str, *, source_dir: Path | None, endpoints: list[str]) -> dict[str, tuple[Bridge, float]]:
    """Build every configured bridge for a target, in config order, timing each (ms).

    A bridge that returns None or raises (missing source, coverage app unreachable) is
    omitted with a log line, so correlation degrades gracefully to whatever is available.
    """
    out: dict[str, tuple[Bridge, float]] = {}
    for name in get_settings().bridge_names.get(target.strip().lower(), []):
        t0 = time.perf_counter()
        try:
            bridge = build_bridge(name, source_dir=source_dir, endpoints=endpoints)
        except Exception as exc:  # e.g. coverage app down
            log.warning("bridge %r unavailable for %s: %s", name, target, exc)
            continue
        if bridge is not None:
            out[name] = (bridge, round((time.perf_counter() - t0) * 1000, 2))
    return out


def get_bridge(target: str, source_dir: Path | None) -> Bridge | None:
    """The single primary bridge for a target (static only; no probing). Convenience."""
    built = build_bridges(target, source_dir=source_dir, endpoints=[])
    return next(iter(built.values()))[0] if built else None


__all__ = ["Bridge", "build_bridge", "build_bridges", "get_bridge"]
