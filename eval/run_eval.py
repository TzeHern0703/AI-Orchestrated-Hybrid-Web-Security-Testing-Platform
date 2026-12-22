"""Run lab scans one after another and record comparable metrics (for the evaluation).

usage: python run_eval.py <out.json> <target>:<mode> [<target>:<mode> ...]
Talks only to the platform's own backend on loopback (127.0.0.1:<BACKEND_PORT>,
read from .env; default 8001).
"""
import json
import sys
import time
import urllib.request
from pathlib import Path


def _api_base() -> str:
    port = "8001"
    env = Path(__file__).resolve().parent.parent / ".env"
    try:
        for line in env.read_text().splitlines():
            if line.strip().startswith("BACKEND_PORT="):
                port = line.split("=", 1)[1].strip()
    except OSError:
        pass
    return f"http://127.0.0.1:{port}"


API = _api_base()


def call(path, body=None, timeout=60):
    req = urllib.request.Request(API + path, data=None if body is None else json.dumps(body).encode(),
                                 headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def run(target, mode):
    sid = call("/scans", {"target": target, "mode": mode})["scan_id"]
    print(f"[{time.strftime('%H:%M:%S')}] {target}/{mode} scan {sid}", flush=True)
    while True:
        try:
            s = call(f"/scans/{sid}", timeout=120)
        except Exception as exc:  # noqa: BLE001 - a transient slow poll must NOT abort a multi-hour run
            print(f"[{time.strftime('%H:%M:%S')}]   poll error ({exc}); retrying", flush=True)
            time.sleep(30)
            continue
        if s["status"] in ("done", "failed"):
            break
        done = " ".join(f"{r['tool']}:{r['findings']}" for r in s["tool_runs"])
        print(f"[{time.strftime('%H:%M:%S')}]   {s['status']} {done}", flush=True)
        time.sleep(30)
    try:
        wire = call(f"/scans/{sid}/wire?limit=1", timeout=300)
    except Exception as exc:  # noqa: BLE001
        wire = {"error": str(exc)}
    by_type = {}
    for f in s["findings"]:
        by_type[f["type"]] = by_type.get(f["type"], 0) + 1
    started = time.mktime(time.strptime(s["started_at"][:19], "%Y-%m-%dT%H:%M:%S"))
    finished = time.mktime(time.strptime(s["finished_at"][:19], "%Y-%m-%dT%H:%M:%S"))
    out = {
        "target": target, "mode": mode, "scan_id": sid, "status": s["status"], "seconds": int(finished - started),
        "tools": [{"tool": r["tool"], "status": r["status"], "findings": r["findings"], "error": r.get("error")}
                  for r in s["tool_runs"]],
        "findings": len(s["findings"]), "by_type": by_type,
        "correlation": s["correlation_summary"],
        "confirmed": [{k: c.get(k) for k in ("type", "endpoint", "http_param", "file_path", "line_no", "confidence")}
                      for c in s["correlations"] if c["status"] == "confirmed"],
        "whitebox_only": [{k: c.get(k) for k in ("type", "file_path", "line_no")}
                          for c in s["correlations"] if c["status"] == "whitebox_only"],
        "decision_log": [{k: d.get(k) for k in ("step", "action", "source", "tool", "reason")} for d in s["decision_log"]],
        "wire": {k: wire.get(k) for k in ("packets", "bytes", "http_requests", "requests_by_tool", "responses_by_class", "error")},
    }
    print(json.dumps(out, indent=1), flush=True)
    return out


if __name__ == "__main__":
    path, specs = sys.argv[1], sys.argv[2:]
    results = []
    for spec in specs:
        target, mode = spec.split(":")
        results.append(run(target, mode))
        with open(path, "w") as fh:
            json.dump(results, fh, indent=1)
    print("ALL DONE", flush=True)
