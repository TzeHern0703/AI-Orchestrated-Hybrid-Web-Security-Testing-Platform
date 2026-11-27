"""Canonical black-box endpoint format: "METHOD /path".

Correlation joins findings on (type, endpoint), so EVERY black-box wrapper must
build `Finding.endpoint` with `normalize_endpoint` instead of formatting its own.
"""

import re
from urllib.parse import unquote, urlsplit

_SLASHES = re.compile(r"/{2,}")


def normalize_endpoint(method: str, url: str) -> str:
    """Canonicalise a request into "METHOD /path".

    - method upper-cased (blank -> GET)
    - scheme, host, port, query string and fragment dropped
      (the parameter name, if any, belongs in `Finding.http_param`)
    - path percent-decoded, repeated slashes collapsed, trailing slash removed
      (root stays "/"); case is preserved because paths are case-sensitive

    >>> normalize_endpoint("get", "http://juiceshop:3000//rest/products/search/?q=1")
    'GET /rest/products/search'
    """
    path = unquote(urlsplit(url).path)
    path = _SLASHES.sub("/", path).rstrip("/") or "/"
    if not path.startswith("/"):
        path = "/" + path
    return f"{(method.strip() or 'GET').upper()} {path}"
