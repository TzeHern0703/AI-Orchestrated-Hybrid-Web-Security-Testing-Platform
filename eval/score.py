"""Score platform scans against an app's answer key (ground truth).

usage:
  python eval/score.py eval/ground_truth/nodegoat.toml <scan_id> [<scan_id> ...] [--json out.json] [--api URL]

Stdlib only (Python 3.11+: tomllib). It reads scans from the platform's own API
(GET /scans/{id}) on loopback; it never talks to a target.

What it reports, per scan:
  * per documented vulnerability: found by black-box? by white-box? CONFIRMED by correlation?
  * recall at three levels:
      all       every documented vulnerability
      in-scope  only types the platform has a class for (PLATFORM_TYPES); the rest
                (e.g. broken access control, mass assignment) no tool here claims to find
      reachable in-scope AND exploitable without logging in (auth = false) AND live in the
                running container (runtime_enabled, default true); the platform does no
                authenticated scanning, and a code path the deployment switches off cannot
                be found from outside, so this is the fairest denominator
  * precision of "confirmed" correlations vs. of raw high-severity black-box findings
    (RQ1: does correlation cut false alarms?)
  * findings that match nothing in the key, by type. These are NOT automatically false
    positives: an answer key lists documented vulnerabilities only, so review them by hand.
"""

import argparse
import json
import re
import sys
import tomllib
import urllib.request
from pathlib import Path

# The platform's vulnerability classes (CLAUDE.md "Key conventions"). A key entry whose type
# is not here is outside what any platform tool claims to detect.
PLATFORM_TYPES = frozenset("""
sqli xss path_traversal file_inclusion rce command_injection ssti ssrf xxe xpath_injection
crlf_injection open_redirect csrf cors_misconfig default_credentials weak_credentials
auth_bypass directory_listing missing_security_header info_disclosure misconfiguration
exposed_panel
""".split())
NOT_A_VULN = frozenset({"open_port", "content_discovery", "technology"})  # recon/tech
LINE_TOLERANCE = 3


def default_api() -> str:
    port = "8000"
    env = Path(__file__).resolve().parent.parent / ".env"
    try:
        for line in env.read_text().splitlines():
            if line.strip().startswith("BACKEND_PORT="):
                port = line.split("=", 1)[1].strip()
    except OSError:
        pass
    return f"http://127.0.0.1:{port}"


# --- matching ---------------------------------------------------------------------------------
def endpoint_regex(template: str) -> re.Pattern:
    if template.strip() == "*":
        return re.compile(r".*")
    parts = re.split(r"(\{[^}/]+\})", template.strip())
    return re.compile("".join("[^/]+" if p.startswith("{") else re.escape(p) for p in parts))


def endpoint_matches(vuln: dict, endpoint: str | None) -> bool:
    return bool(endpoint) and any(endpoint_regex(t).fullmatch(endpoint) for t in vuln.get("endpoints", []))


def _param_name(p: str) -> str:
    # ZAP names OpenAPI path parameters «username»; normalise that (and {username}) away.
    return p.strip().strip("«»{}").strip()


def param_ok(vuln: dict, http_param: str | None) -> bool:
    # A finding without a parameter (endpoint-level evidence) is accepted; one that names a
    # parameter must name one of the vulnerability's parameters.
    return (not vuln.get("params") or http_param is None
            or _param_name(http_param) in {_param_name(p) for p in vuln["params"]})


def file_matches(vuln: dict, file_path: str | None, line_no: int | None) -> bool:
    if not file_path:
        return False
    for spec in vuln.get("files", []):
        path, _, line = spec.partition(":")
        if path != file_path:
            continue
        if not line or (line_no is not None and abs(int(line) - line_no) <= LINE_TOLERANCE):
            return True
    return False


def type_matches(vuln: dict, type_: str | None) -> bool:
    """The platform's class for this vuln, OR a coarser-but-valid class the key explicitly
    accepts via `accept_types` (e.g. gobuster labels a browsable `/ftp` directory
    `info_disclosure`, not `directory_listing` — still a real detection of the same issue)."""
    return type_ == vuln["type"] or type_ in vuln.get("accept_types", [])


def finding_matches(vuln: dict, f: dict) -> bool:
    if not type_matches(vuln, f.get("type")):
        return False
    if f.get("source") == "blackbox":
        return endpoint_matches(vuln, f.get("endpoint")) and param_ok(vuln, f.get("http_param"))
    return file_matches(vuln, f.get("file_path"), f.get("line_no"))


def correlation_matches(vuln: dict, c: dict) -> bool:
    return (c.get("status") == "confirmed" and type_matches(vuln, c.get("type"))
            and (endpoint_matches(vuln, c.get("endpoint")) or file_matches(vuln, c.get("file_path"), c.get("line_no"))))


# --- scoring ----------------------------------------------------------------------------------
def score(key: dict, scan: dict) -> dict:
    vulns = key["vuln"]
    findings = [f for f in scan.get("findings", []) if f.get("type") not in NOT_A_VULN]
    corrs = scan.get("correlations", [])
    rows, matched_ids = [], set()
    for v in vulns:
        bb = sorted({f["tool"] for f in findings if f.get("source") == "blackbox" and finding_matches(v, f)})
        wb = sorted({f["tool"] for f in findings if f.get("source") == "whitebox" and finding_matches(v, f)})
        conf = any(correlation_matches(v, c) for c in corrs)
        matched_ids |= {f["id"] for f in findings if finding_matches(v, f)}
        rows.append({"id": v["id"], "title": v["title"], "type": v["type"], "auth": v.get("auth", False),
                     "in_scope": v["type"] in PLATFORM_TYPES, "derived": v.get("derived", False),
                     "live": v.get("runtime_enabled", True), "manual": v.get("manual", False),
                     "blackbox": bb, "whitebox": wb, "confirmed": conf, "found": bool(bb or wb)})

    def recall(subset):
        return {"found": sum(r["found"] for r in subset), "confirmed": sum(r["confirmed"] for r in subset),
                "total": len(subset)}

    # `manual` vulns can't be auto-scored by (type, endpoint) — e.g. app-wide verbose error
    # pages matched only by a lenient `*` endpoint, which would over-credit unrelated findings.
    # They are listed and shown with their matched tools, but left OUT of the recall denominators.
    auto = [r for r in rows if not r["manual"]]
    in_scope = [r for r in auto if r["in_scope"]]
    confirmed = [c for c in corrs if c.get("status") == "confirmed"]
    confirmed_ok = [c for c in confirmed if any(correlation_matches(v, c) for v in vulns)]
    high = [f for f in findings if f.get("source") == "blackbox" and f.get("severity") in ("high", "critical")]
    high_ok = [f for f in high if f["id"] in matched_ids]
    unmatched: dict[str, int] = {}
    for f in findings:
        if f["id"] not in matched_ids:
            unmatched[f["type"]] = unmatched.get(f["type"], 0) + 1
    return {
        "scan_id": scan.get("scan_id"), "target": scan.get("target"), "mode": scan.get("mode"),
        "status": scan.get("status"), "rows": rows,
        "recall": {"all": recall(auto), "in_scope": recall(in_scope),
                   "reachable": recall([r for r in in_scope if not r["auth"] and r["live"]])},
        "manual": [r["id"] for r in rows if r["manual"]],
        "precision": {"confirmed": {"match": len(confirmed_ok), "total": len(confirmed)},
                      "raw_high_blackbox": {"match": len(high_ok), "total": len(high)}},
        "unmatched_by_type": dict(sorted(unmatched.items(), key=lambda kv: -kv[1])),
    }


# --- output -----------------------------------------------------------------------------------
def _frac(d: dict, num: str = "found", den: str = "total") -> str:
    n, t = d[num], d[den]
    return f"{n}/{t}" + (f" ({100 * n / t:.0f}%)" if t else "")


def print_report(s: dict) -> None:
    print(f"\n=== {s['target']} | mode {s['mode']} | scan {s['scan_id']} ({s['status']}) ===")
    print(f"{'id':10} {'type':24} {'scope':6} {'login':5} {'black-box':22} {'white-box':16} confirmed")
    for r in s["rows"]:
        print(f"{r['id']:10} {r['type'][:24]:24} {'in' if r['in_scope'] else 'out':6} "
              f"{'yes' if r['auth'] else 'no':5} {(','.join(r['blackbox']) or '-')[:22]:22} "
              f"{(','.join(r['whitebox']) or '-')[:16]:16} {'YES' if r['confirmed'] else '-'}"
              + ("   (derived)" if r["derived"] else "") + ("   (off at runtime)" if not r["live"] else "")
              + ("   (manual review)" if r["manual"] else ""))
    rc, p = s["recall"], s["precision"]
    print(f"recall    all {_frac(rc['all'])} | in-scope {_frac(rc['in_scope'])} | "
          f"reachable in-scope {_frac(rc['reachable'])}")
    print(f"confirmed all {_frac(rc['all'], 'confirmed')} | in-scope {_frac(rc['in_scope'], 'confirmed')}")
    print(f"precision confirmed correlations {_frac(p['confirmed'], 'match')} | "
          f"raw high-severity black-box {_frac(p['raw_high_blackbox'], 'match')}")
    if s.get("manual"):
        print("manual-review items (not auto-scored; verify by hand): " + ", ".join(s["manual"]))
    if s["unmatched_by_type"]:
        print("unmatched findings (review by hand, not automatically false positives): "
              + ", ".join(f"{t} {n}" for t, n in s["unmatched_by_type"].items()))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("key", type=Path)
    ap.add_argument("scan_ids", nargs="+")
    ap.add_argument("--api", default=default_api())
    ap.add_argument("--json", type=Path)
    a = ap.parse_args()
    key = tomllib.loads(a.key.read_text(encoding="utf-8"))
    results = []
    for sid in a.scan_ids:
        with urllib.request.urlopen(f"{a.api}/scans/{sid}", timeout=60) as r:
            scan = json.loads(r.read())
        if scan.get("target") != key["app"]:
            print(f"warning: scan {sid} is for {scan.get('target')!r}, key is for {key['app']!r}", file=sys.stderr)
        s = score(key, scan)
        print_report(s)
        results.append(s)
    if a.json:
        a.json.parent.mkdir(parents=True, exist_ok=True)
        a.json.write_text(json.dumps(results, indent=1), encoding="utf-8")
        print(f"\nwrote {a.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
