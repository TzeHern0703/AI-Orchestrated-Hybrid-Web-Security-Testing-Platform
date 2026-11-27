"""Lab-only scope guard. Every network-facing tool run must pass through here.

Black-box tools are scoped by URL (`ensure_lab_url`); white-box tools are scoped by
filesystem path: they may only read under a target's mapped source directory
(`lab_source_dir`), and the wrapper confines itself to that path.
"""

from pathlib import Path
from urllib.parse import urlsplit

from app.core.config import get_settings


class OutOfScopeError(Exception):
    """Raised when a target is not an allow-listed lab host."""


def ensure_lab_url(url: str) -> None:
    host = (urlsplit(url).hostname or "").lower()
    allowed = get_settings().allowed_hosts
    if host not in allowed:
        raise OutOfScopeError(
            f"refusing to target {host or url!r}: not in LAB_ALLOWED_HOSTS {sorted(allowed)}"
        )


def lab_base_url(target: str) -> str:
    """Resolve a lab target name (e.g. "juiceshop") to its base URL, guard applied."""
    settings = get_settings()
    name = target.strip().lower()
    url = settings.target_urls.get(name)
    if name not in settings.allowed_hosts or url is None:
        raise OutOfScopeError(
            f"{target!r} is not a lab target; allowed: {sorted(settings.allowed_hosts)}"
        )
    ensure_lab_url(url)  # the configured URL must itself point at an allowed host
    return url


def lab_source_dir(target: str) -> Path | None:
    """Resolve a lab target name to its baked-in SOURCE dir, or None if unmapped.

    None means white-box tools have nothing to analyse for this target and should
    cleanly no-op (the pipeline enforces that). A mapped path that does not exist is
    an error, surfaced to the white-box wrapper.
    """
    path = get_settings().source_paths.get(target.strip().lower())
    return Path(path) if path else None
