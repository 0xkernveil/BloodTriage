"""Offline checks for the recorded evidence and the calculations used by the report."""
import csv
import json
from pathlib import Path
import shutil
import statistics
import tempfile
import unittest

import analyze
import render


ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / "bench/results/m4"
REPEAT = MAIN / "repeat"
CONTROLS = MAIN / "controls"


def read(base, name):
    return json.loads((base / name).read_text())


class Evidence(unittest.TestCase):
    def test_self_contained_report(self):
        study = render.payload(MAIN)
        self.assertEqual(study["count"], 2756)
        self.assertEqual(len(study["cases"]), 37)
        self.assertEqual(len(study["live"]), 4)
        self.assertEqual(study["files"], "173 files")
        self.assertEqual(render.file_count(1), "1 file")
        for case in study["cases"].values():
            self.assertEqual(len(case["series"]), 2)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"
            render.render("report.html", path, study)
            page = path.read_text()
            self.assertNotIn("/*DATA*/", page)
            for root in ("Users", "home"):
                self.assertNotIn(f"/{root}/", page)
            self.assertNotIn("http://", page)
            self.assertNotIn("https://", page)
            self.assertIn("blood-triage 0.1.0", page)

    def test_artifacts_match(self):
        env = read(MAIN, "environment.json")
        for folder in (REPEAT, CONTROLS):
            self.assertEqual(read(MAIN, "corpus.json"), read(folder, "corpus.json"))
            other = read(folder, "environment.json")
            for key in ("artifacts", "source_tree", "libraries", "cpu", "scanner", "compiler", "ggml"):
                self.assertEqual(env[key], other[key], key)
        mixed = read(MAIN, "validation.json")["mixed"]
        repeated = read(REPEAT, "validation.json")["mixed-10"]
        for field in ("files", "images", "sections", "imports", "libraries"):
            self.assertEqual(repeated[field], 10 * mixed[field], field)
        for key in mixed["output_bytes"]:
            self.assertEqual(repeated["output_bytes"][key], 10 * mixed["output_bytes"][key])
        control = read(CONTROLS, "validation.json")
        for count in (1, 2, 5, 10, 20):
            row = control[f"scale-{count}"]
            for field in ("files", "images", "sections", "imports", "libraries"):
                self.assertEqual(row[field], count * mixed[field])
            for tool in ("bt", "object", "lief-cc"):
                self.assertEqual(row["output_bytes"][tool], count * mixed["output_bytes"][tool])
        for model in ("qwen", "stories"):
            outputs = control[f"{model}-worker"]["output_bytes"]
            self.assertEqual(outputs["gguf-warm"], outputs["gguf-dump"])

    def test_published_statistics(self):
        for base in (MAIN, REPEAT, CONTROLS):
            result = read(base, "summary.json")
            env, _, _, _ = analyze.load(base)
            rows = []
            for f in base.glob("run-*.csv"):
                with f.open(newline="") as stream:
                    rows.extend(csv.DictReader(stream))
            self.assertEqual(result["observations"], len(rows))
            self.assertEqual(set(result["cases"]), set(env["cases"]))
            for case, methods in result["cases"].items():
                config = env["cases"][case]
                self.assertEqual(set(methods), set(config["methods"]))
                for name, rec in methods.items():
                    raw = [int(r["wall_ns"]) / 1e6 for r in rows if r["case"] == case and r["method"] == name]
                    p = statistics.quantiles(raw, n=10, method="inclusive")
                    self.assertEqual(rec["n"], len(raw))
                    self.assertAlmostEqual(rec["median_ms"], statistics.median(raw))
                    self.assertAlmostEqual(rec["p10_ms"], p[0])
                    self.assertAlmostEqual(rec["p90_ms"], p[-1])
                    if name in ("bt", "bt-text") or config["domain"] in ("start", "context", "full"):
                        self.assertNotIn("ratio", rec)
                        continue
                    ratio = statistics.median(raw) / methods["bt"]["median_ms"]
                    self.assertAlmostEqual(rec["ratio"], ratio)
                    left, right = rec["interval"]
                    self.assertLessEqual(left, right)
                    if rec["direction"] == "blood":
                        self.assertGreater(min([left, ratio, *rec["series_ratios"]]), 1)
                    if rec["direction"] == "peer":
                        self.assertLess(max([right, ratio, *rec["series_ratios"]]), 1)

    def test_fixed_ratio_bootstrap(self):
        self.assertEqual(analyze.bootstrap([[(3, 6), (7, 14)], [(2, 4), (5, 10)]], "fixed"), [2, 2])

    def test_detects_invalid_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp)
            for path in MAIN.glob("*.*"):
                if path.is_file():
                    shutil.copy(path, dst)
            csv_file = sorted(dst.glob("run-*.csv"))[0]
            with csv_file.open(newline="") as stream:
                header, *original = csv.reader(stream)
            http = next(i for i, row in enumerate(original) if row[-1])
            for change in ("drop", "duplicate", "http", "exit", "duration", "position"):
                with self.subTest(change=change):
                    rows = [r[:] for r in original]
                    if change == "drop":
                        rows.pop()
                    elif change == "duplicate":
                        rows.append(rows[0])
                    elif change == "http":
                        rows[http][-1] = "17"
                    elif change == "exit":
                        rows[0][8] = "2"
                    elif change == "duration":
                        rows[0][5] = "0"
                    else:
                        rows[0][3] = "42"
                    with csv_file.open("w", newline="") as stream:
                        csv.writer(stream).writerows([header, *rows])
                    with self.assertRaises(ValueError):
                        analyze.load(dst)


if __name__ == "__main__":
    unittest.main()
