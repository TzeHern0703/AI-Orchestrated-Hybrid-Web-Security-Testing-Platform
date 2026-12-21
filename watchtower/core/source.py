"""Resolve a source target to a local directory for white-box (SAST) tools.

Black-box tools attack a live target over the network. White-box tools read
source code instead, so they need a local directory. A source target may be:

- a git repository URL (``https://github.com/owner/repo``), cloned once; or
- a path to a directory already on disk.

A git URL is cloned a single time per process and cached, so semgrep, bandit
and njsscan scanning the same codebase share one checkout instead of cloning
it three times. Cloned checkouts are removed when the process exits.
"""

import atexit
import logging
import os
import shutil
import subprocess
import tempfile

from watchtower.core.targets import looks_like_git_repo

# Cache resolved source dirs per process, keyed by the original source target,
# so repeated white-box tools reuse a single checkout.
_resolved: dict[str, str] = {}
_temp_dirs: list[str] = []


def _cleanup():
    for path in _temp_dirs:
        shutil.rmtree(path, ignore_errors=True)


atexit.register(_cleanup)


class SourceError(Exception):
    """The source target could not be resolved to a readable local directory."""


def resolve_source(source: str | None, timeout: int = 300) -> str:
    """Return a local directory for `source`, cloning a git URL if needed.

    Raises SourceError when no source is given or it cannot be resolved, so a
    white-box tool can report a clear "skipped" message rather than crash.
    """
    if not source or not source.strip():
        raise SourceError(
            "no source provided. White-box tools need source code: pass "
            "--source <git-url|local-path> (e.g. --source https://github.com/owner/repo)."
        )

    source = source.strip()
    if source in _resolved:
        return _resolved[source]

    # A path that already exists on disk is used in place.
    if os.path.isdir(source):
        _resolved[source] = source
        return source

    if not looks_like_git_repo(source):
        raise SourceError(
            f"'{source}' is neither an existing directory nor a git repository URL. "
            "Pass a local path or a repo URL such as https://github.com/owner/repo."
        )

    tmp_dir = tempfile.mkdtemp(prefix="watchtower-src-")
    logging.info(f"Cloning source for white-box analysis: {source}")
    try:
        clone = subprocess.run(
            ["git", "clone", "--depth", "1", source, tmp_dir],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except Exception as e:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise SourceError(f"failed to clone {source}: {e}")

    if clone.returncode != 0:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise SourceError(f"failed to clone {source}.\n{clone.stderr.strip()}")

    _temp_dirs.append(tmp_dir)
    _resolved[source] = tmp_dir
    return tmp_dir
