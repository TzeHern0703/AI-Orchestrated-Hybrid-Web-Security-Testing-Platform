"""Tests for the scorer's matching rules. Run: python -m unittest eval/test_score.py"""

import sys
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score  # noqa: E402

SQLI = {"id": "X-1", "title": "t", "type": "sqli", "endpoints": ["GET /users/v1/{username}"],
        "params": ["username"], "files": ["models/user_model.py:72"]}


def bb(**kw):
    return {"id": kw.pop("id", "f"), "source": "blackbox", "tool": "zap", "severity": "high", **kw}


def wb(**kw):
    return {"id": kw.pop("id", "w"), "source": "whitebox", "tool": "semgrep", "severity": "high", **kw}


class Matching(unittest.TestCase):
    def test_template_matches_concrete_path_segment_only(self):
        self.assertTrue(score.endpoint_matches(SQLI, "GET /users/v1/'"))
        self.assertFalse(score.endpoint_matches(SQLI, "GET /users/v1/a/b"))
        self.assertFalse(score.endpoint_matches(SQLI, "POST /users/v1/a"))  # method matters
        self.assertTrue(score.endpoint_matches({"endpoints": ["*"]}, "GET /anything"))

    def test_param_names_from_zap_openapi_are_normalised(self):
        self.assertTrue(score.param_ok(SQLI, "«username»"))
        self.assertTrue(score.param_ok(SQLI, None))  # endpoint-level evidence
        self.assertFalse(score.param_ok(SQLI, "email"))

    def test_file_line_tolerance_and_file_level_entries(self):
        self.assertTrue(score.file_matches(SQLI, "models/user_model.py", 74))
        self.assertFalse(score.file_matches(SQLI, "models/user_model.py", 80))
        self.assertFalse(score.file_matches(SQLI, "models/user_model.py", None))
        self.assertTrue(score.file_matches({"files": ["app/routes/index.js"]}, "app/routes/index.js", 999))

    def test_type_must_match(self):
        self.assertFalse(score.finding_matches(SQLI, bb(type="xss", endpoint="GET /users/v1/x")))


class Scoring(unittest.TestCase):
    def test_recall_precision_and_false_confirmation(self):
        key = {"app": "vampi", "vuln": [SQLI, {**SQLI, "id": "X-2", "type": "mass_assignment", "auth": False}]}
        scan = {"findings": [
            bb(id="a", type="sqli", endpoint="GET /users/v1/'", http_param="«username»"),
            wb(id="b", type="sqli", file_path="models/user_model.py", line_no=72),
            bb(id="c", type="unclassified", endpoint="POST /login", severity="low"),
            bb(id="d", type="open_port", severity="info"),  # recon: ignored
        ], "correlations": [
            {"status": "confirmed", "type": "sqli", "endpoint": "GET /users/v1/{username}",
             "file_path": "models/user_model.py", "line_no": 72},
            {"status": "confirmed", "type": "unclassified", "endpoint": "POST /login",
             "file_path": "config.py", "line_no": 13},  # matches nothing in the key
        ]}
        s = score.score(key, scan)
        row = s["rows"][0]
        self.assertEqual((row["blackbox"], row["whitebox"], row["confirmed"]), (["zap"], ["semgrep"], True))
        self.assertEqual(s["recall"]["all"], {"found": 1, "confirmed": 1, "total": 2})
        self.assertEqual(s["recall"]["in_scope"]["total"], 1)  # mass_assignment is out of scope
        self.assertEqual(s["precision"]["confirmed"], {"match": 1, "total": 2})
        self.assertEqual(s["unmatched_by_type"], {"unclassified": 1})


    def test_runtime_disabled_entries_leave_the_reachable_denominator(self):
        off = {**SQLI, "id": "X-3", "auth": False, "runtime_enabled": False}
        s = score.score({"app": "x", "vuln": [{**SQLI, "auth": False}, off]}, {"findings": [], "correlations": []})
        self.assertEqual(s["recall"]["in_scope"]["total"], 2)
        self.assertEqual(s["recall"]["reachable"]["total"], 1)
        self.assertEqual([r["live"] for r in s["rows"]], [True, False])


class AnswerKeys(unittest.TestCase):
    def test_every_key_entry_is_well_formed(self):
        for path in (Path(__file__).resolve().parent / "ground_truth").glob("*.toml"):
            key = tomllib.loads(path.read_text(encoding="utf-8"))
            ids = [v["id"] for v in key["vuln"]]
            self.assertEqual(len(ids), len(set(ids)), path.name)
            for v in key["vuln"]:
                for field in ("id", "title", "type", "endpoints", "files", "auth", "evidence"):
                    self.assertIn(field, v, f"{path.name} {v.get('id')}: missing {field}")
                for ep in v["endpoints"]:
                    self.assertRegex(ep, r"^(\*|(GET|POST|PUT|DELETE|PATCH) /\S*)$", f"{path.name} {v['id']}")


if __name__ == "__main__":
    unittest.main()
