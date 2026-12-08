"""Tests for the RQ3 runner's pure aggregation + the genuinely-LLM-driven flag, with
synthetic runs (no real API / LLM). Run: python -m unittest eval/test_run_rq3.py"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_rq3  # noqa: E402


def _run(target, mode, seconds, findings, confirmed, decision_log):
    return {"target": target, "mode": mode, "scan_id": f"{target}-{mode}-{seconds}",
            "status": "done", "seconds": seconds, "findings": findings,
            "confirmed": [{} for _ in range(confirmed)], "decision_log": decision_log}


AI_DRIVEN = [{"step": 1, "action": "run_nmap", "source": "ai", "tool": "nmap", "reason": "recon first"},
             {"step": 2, "action": "finish", "source": "ai", "tool": None, "reason": "done"}]
AI_FELL_BACK = [{"step": 1, "action": "error", "source": "ai", "tool": None, "reason": "timed out"},
                {"step": 2, "action": "run_nmap", "source": "fallback", "tool": "nmap", "reason": "safety net"}]
ALL_FALLBACK = [{"step": 1, "action": "run_nmap", "source": "fallback", "tool": "nmap", "reason": "safety net"}]


class IsLLMDriven(unittest.TestCase):
    def test_true_when_ai_chose_a_tool_and_no_error(self):
        self.assertTrue(run_rq3.is_llm_driven(AI_DRIVEN))

    def test_false_on_error_step(self):
        self.assertFalse(run_rq3.is_llm_driven(AI_FELL_BACK))

    def test_false_when_only_fallback(self):
        self.assertFalse(run_rq3.is_llm_driven(ALL_FALLBACK))

    def test_false_on_empty_log(self):
        self.assertFalse(run_rq3.is_llm_driven([]))

    def test_true_when_tool_field_stripped(self):
        # run_eval saves decision-log entries WITHOUT the `tool` field; a genuinely AI-driven
        # run must still be detected from source+action alone (regression for the flag that
        # mis-counted every AI run as fell-back).
        stripped = [{"step": 1, "action": "run_nmap", "source": "ai", "reason": "recon"},
                    {"step": 2, "action": "finish", "source": "ai", "reason": "done"}]
        self.assertTrue(run_rq3.is_llm_driven(stripped))


class Aggregate(unittest.TestCase):
    def test_groups_by_target_and_mode_with_stats(self):
        runs = [
            _run("vampi", "fixed", 100, 50, 1, []),
            _run("vampi", "fixed", 120, 60, 1, []),
            _run("vampi", "ai", 200, 40, 2, AI_DRIVEN),
            _run("vampi", "ai", 220, 44, 0, AI_FELL_BACK),   # fell back -> not valid
        ]
        summary = run_rq3.aggregate(runs)
        self.assertEqual(set(summary), {"vampi/fixed", "vampi/ai"})

        fixed = summary["vampi/fixed"]
        self.assertEqual(fixed["runs"], 2)
        self.assertEqual(fixed["seconds"], {"n": 2, "mean": 110.0, "min": 100, "max": 120})
        self.assertNotIn("llm_driven_runs", fixed)   # only meaningful for ai

        ai = summary["vampi/ai"]
        self.assertEqual(ai["runs"], 2)
        self.assertEqual(ai["llm_driven_runs"], 1)    # one driven, one fell back
        self.assertTrue(ai["valid_for_rq3"])
        self.assertEqual(ai["confirmed"], {"n": 2, "mean": 1.0, "min": 0, "max": 2})
        # the fell-back run is flagged not-LLM-driven in its per-run row
        fell = next(p for p in ai["per_run"] if p["scan_id"] == "vampi-ai-220")
        self.assertFalse(fell["llm_driven"])

    def test_all_ai_runs_fell_back_is_not_valid_for_rq3(self):
        runs = [_run("x", "ai", 10, 1, 0, AI_FELL_BACK), _run("x", "ai", 11, 1, 0, ALL_FALLBACK)]
        ai = run_rq3.aggregate(runs)["x/ai"]
        self.assertEqual(ai["llm_driven_runs"], 0)
        self.assertFalse(ai["valid_for_rq3"])


if __name__ == "__main__":
    unittest.main()
