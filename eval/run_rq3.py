"""RQ3: a fair AI-vs-fixed comparison. Runs each app N times per mode (fixed, ai),
records comparable per-run metrics, and aggregates them so the AI and fixed pipelines can
be compared on coverage, confirmed correlations and time WITH variance across runs.

usage: python eval/run_rq3.py <out.json> <target> [<target> ...] [--runs N] [--modes fixed,ai]

Talks only to the platform's own backend on loopback (reuses run_eval.run). A `ai` run
counts for RQ3 only if it was GENUINELY LLM-driven: the AI loop chose at least one tool and
did NOT error out into the rule-based fallback (a timeout/LLMError makes it not-LLM-driven,
so it must not be read as evidence about the AI). The pure helpers below are unit-tested
with synthetic runs (no real API / LLM calls).
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def is_llm_driven(decision_log: list[dict]) -> bool:
    """True iff the AI orchestrator genuinely drove the run: at least one AI-chosen tool
    action and no LLM error step (an `action == "error"` entry means the whole loop fell
    back). Detected from `source`/`action` (an AI step that ran a tool is `source == "ai"`
    with an `action` like `run_nmap`), NOT from `tool` -- run_eval persists only a subset of
    each decision-log entry's fields and drops `tool`, so depending on it mis-flagged every
    genuinely AI-driven run as fell-back."""
    if any(d.get("action") == "error" for d in decision_log):
        return False
    return any(d.get("source") == "ai" and str(d.get("action") or "").startswith("run_")
               for d in decision_log)


def _stats(nums: list[float]) -> dict:
    nums = [n for n in nums if n is not None]
    if not nums:
        return {"n": 0, "mean": None, "min": None, "max": None}
    return {"n": len(nums), "mean": round(sum(nums) / len(nums), 2), "min": min(nums), "max": max(nums)}


def aggregate(runs: list[dict]) -> dict:
    """Group per-run metrics by "<target>/<mode>" and summarise each group with mean/min/max
    across its runs. For `ai` groups, also count how many runs were genuinely LLM-driven —
    only those are valid RQ3 evidence."""
    groups: dict[str, list[dict]] = {}
    for r in runs:
        groups.setdefault(f"{r['target']}/{r['mode']}", []).append(r)

    summary: dict[str, dict] = {}
    for key, rs in groups.items():
        mode = rs[0]["mode"]
        per_run = [{
            "scan_id": r.get("scan_id"),
            "status": r.get("status"),
            "seconds": r.get("seconds"),
            "findings": r.get("findings"),
            "confirmed": len(r.get("confirmed") or []),
            "llm_driven": is_llm_driven(r.get("decision_log") or []) if mode == "ai" else None,
        } for r in rs]
        group = {
            "mode": mode,
            "runs": len(rs),
            "seconds": _stats([p["seconds"] for p in per_run]),
            "findings": _stats([p["findings"] for p in per_run]),
            "confirmed": _stats([p["confirmed"] for p in per_run]),
            "per_run": per_run,
        }
        if mode == "ai":
            group["llm_driven_runs"] = sum(1 for p in per_run if p["llm_driven"])
            group["valid_for_rq3"] = group["llm_driven_runs"] > 0
        summary[key] = group
    return summary


def _parse_args(argv: list[str]):
    out, rest = argv[0], argv[1:]
    runs, modes, targets = 3, ["fixed", "ai"], []
    i = 0
    while i < len(rest):
        if rest[i] == "--runs":
            runs = int(rest[i + 1]); i += 2
        elif rest[i] == "--modes":
            modes = rest[i + 1].split(","); i += 2
        else:
            targets.append(rest[i]); i += 1
    return out, targets, runs, modes


def main(argv: list[str]) -> None:
    import run_eval  # local; talks to the loopback backend
    out, targets, n, modes = _parse_args(argv)
    runs: list[dict] = []
    for target in targets:
        for mode in modes:
            for _ in range(n):
                runs.append(run_eval.run(target, mode))
                with open(out, "w") as fh:
                    json.dump({"runs": runs, "summary": aggregate(runs)}, fh, indent=1)
    print("RQ3 SUMMARY:")
    print(json.dumps(aggregate(runs), indent=1), flush=True)
    print("ALL DONE", flush=True)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    main(sys.argv[1:])
