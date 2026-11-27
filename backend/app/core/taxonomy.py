"""Shared vuln-class taxonomy: the `Finding.type` values all tools map onto.

Correlation joins on `type`, so every wrapper that maps via CWE uses this table
rather than its own. Tool-specific maps (nuclei tags, ZAP plugin IDs) live in the
wrappers and must emit values from the same vocabulary.
"""

FALLBACK_TYPE = "unclassified"

# Specific CWEs: precise enough to decide the class on their own.
SPECIFIC_CWE: dict[str, str] = {
    "cwe-89": "sqli",
    "cwe-79": "xss",
    "cwe-22": "path_traversal",
    "cwe-98": "file_inclusion",
    "cwe-77": "command_injection",
    "cwe-78": "command_injection",
    "cwe-94": "rce",
    "cwe-1336": "ssti",
    "cwe-918": "ssrf",
    "cwe-611": "xxe",
    "cwe-643": "xpath_injection",
    "cwe-113": "crlf_injection",
    "cwe-601": "open_redirect",
    "cwe-352": "csrf",
    "cwe-942": "cors_misconfig",
    "cwe-798": "default_credentials",
    "cwe-1391": "default_credentials",
    "cwe-548": "directory_listing",
}

# Generic CWEs: use only after a tool's own, more specific signals.
# (CWE-200 is also attached to tech-detection templates.)
GENERIC_CWE: dict[str, str] = {
    "cwe-200": "info_disclosure",
}


def cwe_key(value: object) -> str:
    """Normalise 89 / "89" / "CWE-89" / "cwe-89" to "cwe-89" ("" if unusable)."""
    text = str(value).strip().lower().removeprefix("cwe-")
    return f"cwe-{text}" if text.isdigit() and text not in ("0", "-1") else ""
