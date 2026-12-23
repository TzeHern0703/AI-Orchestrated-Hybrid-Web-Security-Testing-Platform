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

    def test_accept_types_allows_a_coarser_platform_class(self):
        v = {"id": "d", "title": "t", "type": "directory_listing", "endpoints": ["GET /ftp"],
             "files": [], "accept_types": ["info_disclosure"]}
        # the finer class matches, and so does the explicitly accepted coarser one
        self.assertTrue(score.finding_matches(v, bb(type="directory_listing", endpoint="GET /ftp")))
        self.assertTrue(score.finding_matches(v, bb(type="info_disclosure", endpoint="GET /ftp")))
        # an unrelated class still does not
        self.assertFalse(score.finding_matches(v, bb(type="xss", endpoint="GET /ftp")))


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


    def test_manual_vuln_is_listed_but_left_out_of_recall(self):
        auto = {**SQLI, "id": "A-1", "auth": False}
        man = {**SQLI, "id": "M-1", "type": "info_disclosure", "endpoints": ["*"],
               "params": [], "files": [], "auth": False, "manual": True}
        scan = {"findings": [bb(id="x", type="info_disclosure", endpoint="GET /ftp", severity="low")],
                "correlations": []}
        s = score.score({"app": "x", "vuln": [auto, man]}, scan)
        self.assertEqual(s["manual"], ["M-1"])
        # the manual row is dropped from every recall denominator (only the auto vuln counts)
        self.assertEqual(s["recall"]["all"]["total"], 1)
        self.assertEqual(s["recall"]["in_scope"]["total"], 1)
        self.assertEqual(s["recall"]["reachable"]["total"], 1)
        # but it is still present as a row (shown, marked manual)
        self.assertEqual({r["id"] for r in s["rows"]}, {"A-1", "M-1"})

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
