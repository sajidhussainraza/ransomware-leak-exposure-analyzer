import csv, io, json, subprocess, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ransomware_leak_exposure_analyzer as tool

GOOD = {"assets":[{"id":"site","exposure":"internet","data_classification":"public","records":0,"encryption_at_rest":True,"access_logging":True,"dlp_monitored":True,"retention_days":365,"owner":"web","last_reviewed_days_ago":10}]}
BAD = {"assets":[{"id":"db","exposure":"internet","data_classification":"regulated","records":100000,"encryption_at_rest":False,"access_logging":False,"dlp_monitored":False}]}

class AuditTests(unittest.TestCase):
    def test_good_scores_high(self):
        r = tool.audit(json.loads(json.dumps(GOOD)))
        self.assertGreaterEqual(r["score"], 90)
    def test_bad_scores_low(self):
        r = tool.audit(json.loads(json.dumps(BAD)))
        self.assertLess(r["score"], 60)
    def test_good_beats_bad(self):
        self.assertGreater(tool.audit(GOOD)["score"], tool.audit(BAD)["score"])
    def test_grade_matches_score(self):
        r = tool.audit(GOOD)
        self.assertEqual(r["grade"], tool.grade_for(r["score"]))
    def test_findings_have_fixes(self):
        for f in tool.audit(BAD)["findings"]:
            self.assertTrue(f["fix"] and f["title"] and f["severity"])
    def test_findings_sorted_by_severity(self):
        order = {"critical":0,"high":1,"medium":2,"low":3}
        sevs = [order[f["severity"]] for f in tool.audit(BAD)["findings"]]
        self.assertEqual(sevs, sorted(sevs))
    def test_rejects_non_object(self):
        with self.assertRaises(ValueError): tool.audit([])
    def test_rejects_empty_items(self):
        key = [k for k in GOOD if isinstance(GOOD[k], list)][0]
        with self.assertRaises(ValueError): tool.audit({key: []})
    def test_rejects_duplicate_ids(self):
        d = json.loads(json.dumps(GOOD)); key = [k for k in d if isinstance(d[k], list)][0]
        d[key].append(json.loads(json.dumps(d[key][0])))
        with self.assertRaises(ValueError): tool.audit(d)
    def test_rejects_missing_id(self):
        d = json.loads(json.dumps(GOOD)); key = [k for k in d if isinstance(d[k], list)][0]
        del d[key][0]["id"]
        with self.assertRaises(ValueError): tool.audit(d)
    def test_render_text(self):
        out = tool.render(tool.audit(GOOD), "text")
        self.assertIn("Score:", out); self.assertIn("Verdict:", out)
    def test_render_json_roundtrip(self):
        r = tool.audit(BAD)
        self.assertEqual(json.loads(tool.render(r, "json"))["score"], r["score"])
    def test_render_csv_parses(self):
        rows = list(csv.reader(io.StringIO(tool.render(tool.audit(BAD), "csv"))))
        self.assertEqual(rows[0][0], "severity"); self.assertGreater(len(rows), 1)
    def test_cli_success_and_fail_below(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)/"in.json"; p.write_text(json.dumps(GOOD))
            self.assertEqual(tool.main([str(p)]), 0)
            p.write_text(json.dumps(BAD))
            self.assertEqual(tool.main([str(p), "--fail-below", "90"]), 1)
            self.assertEqual(tool.main([str(p), "--fail-below", "0"]), 0)
    def test_cli_missing_file_exit_2(self):
        self.assertEqual(tool.main(["/nonexistent/nope.json"]), 2)
    def test_cli_invalid_json_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)/"bad.json"; p.write_text("{not json")
            self.assertEqual(tool.main([str(p)]), 2)
    def test_cli_output_file_and_formats(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)/"in.json"; p.write_text(json.dumps(GOOD))
            for fmt in ("text","json","csv"):
                out = Path(td)/f"r.{fmt}"
                self.assertEqual(tool.main([str(p),"--format",fmt,"--output",str(out)]), 0)
                self.assertTrue(out.read_text().strip())
    def test_cli_fail_below_out_of_range(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)/"in.json"; p.write_text(json.dumps(GOOD))
            self.assertEqual(tool.main([str(p),"--fail-below","101"]), 2)
    def test_subprocess_entrypoint(self):
        root = Path(__file__).resolve().parents[1]
        script = next(root.glob("*.py"))
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)/"in.json"; p.write_text(json.dumps(GOOD))
            r = subprocess.run([sys.executable, str(script), str(p), "--format","json"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("score", json.loads(r.stdout))
    def test_internet_regulated_is_critical(self):
        f = tool.audit(BAD)["findings"]
        self.assertTrue(any(x["severity"]=="critical" for x in f))
    def test_more_records_more_risk(self):
        base = {"id":"a","exposure":"internal","data_classification":"confidential","encryption_at_rest":True,"access_logging":True,"dlp_monitored":True,"retention_days":365,"owner":"o","last_reviewed_days_ago":1}
        small = tool.audit({"assets":[dict(base, records=10)]})["score"]
        big = tool.audit({"assets":[dict(base, records=1000000)]})["score"]
        self.assertLess(big, small)
    def test_worst_asset_dominates(self):
        good = GOOD["assets"][0]
        mixed = tool.audit({"assets":[good, BAD["assets"][0]]})["score"]
        self.assertLess(mixed, 60)
    def test_public_data_no_sensitive_findings(self):
        ids = [x["id"] for x in tool.audit(GOOD)["findings"]]
        self.assertNotIn("unencrypted-sensitive-data", ids)
    def test_invalid_exposure_rejected(self):
        with self.assertRaises(ValueError):
            tool.audit({"assets":[{"id":"x","exposure":"moon","data_classification":"public"}]})
    def test_negative_records_rejected(self):
        with self.assertRaises(ValueError):
            tool.audit({"assets":[{"id":"x","exposure":"internal","data_classification":"public","records":-1}]})

if __name__ == "__main__":
    unittest.main()
