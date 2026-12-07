"""Run:  py tests\\test_detection.py   (exit 0 = all scenarios detected, 0 false positives)"""
import json, os, runpy, stat, sys
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "Python"))
import detect_suspicious as d

csv_path = os.path.join(ROOT, "exports", "audit_synthetic.csv")
if os.path.exists(csv_path):
    os.chmod(csv_path, stat.S_IWRITE)             # may be read-only if sealed earlier
# generate synthetic data in-process (no subprocess -> no dependency on the 'python' alias)
sys.argv = ["make_synthetic_audit.py", csv_path]
runpy.run_path(os.path.join(ROOT, "tests", "make_synthetic_audit.py"), run_name="__main__")
truth = json.load(open(csv_path.replace(".csv", "_truth.json")))["expected"]
cfg = json.load(open(d.DEFAULT_CONFIG))
found = d.run_detection(d.load_events(csv_path), cfg)

detected = {(f["rule"], f["user"]) for f in found if f["severity"] != "LOW"}
expected = set(truth.items())
tp, fp, fn = detected & expected, detected - expected, expected - detected
print(f"Expected {len(expected)} | detected correctly {len(tp)} | false positives {len(fp)} | missed {len(fn)}")
for x in sorted(fp): print("  FALSE POSITIVE:", x)
for x in sorted(fn): print("  MISSED        :", x)
s04 = next(f for f in found if f["rule"] == "S04")
assert s04["event_count"] == 60, f"FGA duplicates were counted: {s04['event_count']}"
assert "hc.patients" in s04["evidence_sql"], "FGA SQL text not attached as evidence"
print("FGA de-duplication + SQL evidence: OK")
sys.exit(0 if not fp and not fn else 1)
