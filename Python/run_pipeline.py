"""End-to-end pipeline: validate -> seal evidence -> detect -> alert -> dashboard.
    python Python/run_pipeline.py exports/audit_export.csv
Exit: 0 clean | 2 HIGH/CRITICAL findings | 3 evidence tampered | 1 error
"""
import json
import os
import subprocess
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import alerting
import dashboard
import detect_suspicious as d
import evidence_protect as ev


def main(csv_path):
    cfg = json.load(open(d.DEFAULT_CONFIG, encoding="utf-8"))
    t0 = datetime.now()
    # 1) integrity: seal on first run, verify afterwards
    if os.path.basename(csv_path) in ev.load_manifest():
        if not ev.verify(csv_path):
            return 3
    else:
        ev.seal(csv_path)
    # 2) detection
    events = d.load_events(csv_path)
    findings = d.run_detection(events, cfg)
    elapsed = (datetime.now() - t0).total_seconds()
    base = d.write_findings(findings, len(events), csv_path, "reports", t0, elapsed)
    # 3) alerts (de-duplicated)
    sent = alerting.dispatch(findings, cfg["alerting"]["min_severity"])
    # 4) dashboard
    out = os.path.join("reports", "dashboard.html")
    open(out, "w", encoding="utf-8").write(dashboard.build(events, findings, csv_path))
    print(f"\n{len(events)} events | {len(findings)} findings | {len(sent)} new alerts | {elapsed:.3f}s")
    print("Outputs:", base + ".csv/.json,", out, ", logs/alerts.log")
    return 2 if any(f["severity"] in ("HIGH", "CRITICAL") for f in findings) else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
