"""End-to-end pipeline: validate -> seal evidence -> detect -> alert -> dashboard.
    python Python/run_pipeline.py exports/audit_export.csv
    python Python/run_pipeline.py exports/audit_export.csv --since "2026-12-19 01:26:24"
    python Python/run_pipeline.py exports/audit_export.csv --since-file exports/sim_start.txt
--since / --since-file analyse only the events from that moment (e.g. the last simulation): the whole
CSV is still sealed/verified, only the detection and the dashboard are restricted.
Exit: 0 clean | 2 HIGH/CRITICAL findings | 3 evidence tampered | 1 error
"""
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import alerting
import dashboard
import detect_suspicious as d
import evidence_protect as ev


def parse_since(value=None, path=None):
    """'YYYY-MM-DD HH24:MI:SS' given directly or found in a file (e.g. exports/sim_start.txt)."""
    text = value if value else (open(path, encoding="utf-8", errors="ignore").read() if path else "")
    m = re.search(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", text)
    if (value or path) and not m:
        sys.exit("ERROR: no 'YYYY-MM-DD HH:MM:SS' timestamp found in " + (value or path))
    return datetime.strptime(m.group(0), "%Y-%m-%d %H:%M:%S") if m else None


def main(csv_path, since=None):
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
    if since:
        events = [e for e in events if e["ts"] >= since]
        print(f"Restricted to events since {since} ({len(events)} events)")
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
    import argparse
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("csv")
    ap.add_argument("--since")
    ap.add_argument("--since-file")
    a = ap.parse_args()
    sys.exit(main(a.csv, parse_since(a.since, a.since_file)))
