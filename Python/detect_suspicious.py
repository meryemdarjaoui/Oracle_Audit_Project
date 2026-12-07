"""Detect suspicious activities (S01-S05) in an Oracle audit CSV export.

Usage:
    python Python/detect_suspicious.py exports/audit_export.csv
    python Python/detect_suspicious.py exports/audit_export.csv --config Python/config/rules.json --out reports

Input : CSV following the 11-column data contract (see validate_audit_csv.py).
Output: reports/findings_<timestamp>.csv + .json and a console summary.
Exit  : 0 = no HIGH/CRITICAL finding, 2 = at least one HIGH/CRITICAL finding, 1 = error.
"""
import argparse
import csv
import json
import os
import sys
from bisect import bisect_left
from collections import defaultdict
from datetime import datetime, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG = os.path.join(HERE, "config", "rules.json")
SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


# ----------------------------------------------------------------- loading
def read_rows(path):
    for enc in ("utf-8-sig", "cp1252", "cp850"):          # SQL*Plus on Windows is not always UTF-8
        try:
            with open(path, newline="", encoding=enc) as f:
                # SQL*Plus SPOOL often writes a leading blank line: drop blank lines before parsing
                return list(csv.DictReader(l for l in f if l.strip()))
        except UnicodeDecodeError:
            continue
    raise SystemExit("ERROR: cannot decode " + path)


def load_events(path):
    events = []
    for r in read_rows(path):
        r = {k.strip().lower(): (v or "").strip() for k, v in r.items() if k}
        try:
            r["ts"] = datetime.strptime(r["event_timestamp"], "%Y-%m-%d %H:%M:%S")
            r["rc"] = int(r["return_code"] or 0)
        except (ValueError, KeyError):
            continue                                       # malformed line: skipped (counted by validator)
        r["user"] = r["dbusername"].upper()
        r["action"] = r["action_name"].upper()
        r["obj"] = r["object_name"].upper()
        r["schema"] = r["object_schema"].upper()
        r["fga"] = bool(r.get("unified_audit_policies"))      # row coming from a FGA policy
        events.append(r)
    events.sort(key=lambda e: e["ts"])
    return events


def finding(rule, severity, user, start, end, count, detail):
    return {"rule": rule, "severity": severity, "user": user,
            "first_event": start.strftime("%Y-%m-%d %H:%M:%S"),
            "last_event": end.strftime("%Y-%m-%d %H:%M:%S"),
            "event_count": count, "detail": detail}


def sliding_bursts(timestamps, threshold, window):
    """Greedy non-overlapping bursts: >= threshold events inside `window`."""
    bursts, i, n = [], 0, len(timestamps)
    while i < n:
        j = i
        while j + 1 < n and timestamps[j + 1] - timestamps[i] <= window:
            j += 1
        if j - i + 1 >= threshold:
            bursts.append((i, j))
            i = j + 1
        else:
            i += 1
    return bursts


# ------------------------------------------------------------------- rules
def s01_failed_logons(events, cfg):
    p = cfg["s01_failed_logons"]
    window = timedelta(minutes=p["window_minutes"])
    out = []
    by_user = defaultdict(list)
    ok_logons = defaultdict(list)                          # successful logons per user (Week 3: indexed lookup)
    for e in events:
        if e["action"] == "LOGON" and e["rc"] in cfg["failed_logon_return_codes"]:
            by_user[e["user"]].append(e)
        elif e["action"] == "LOGON" and e["rc"] == 0:
            ok_logons[e["user"]].append(e["ts"])
    for user, evs in by_user.items():
        ts = [e["ts"] for e in evs]
        ok = sorted(ok_logons.get(user, []))
        for i, j in sliding_bursts(ts, p["threshold"], window):
            start, end = ts[i], ts[j]
            # O(log n) instead of scanning every event for each burst (98 s -> ms on 3000 bursts)
            k = bisect_left(ok, end)
            success_after = k < len(ok) and ok[k] <= end + window
            sev = "CRITICAL" if success_after else "HIGH"
            note = " followed by a SUCCESSFUL logon (possible brute force success)" if success_after else ""
            out.append(finding("S01", sev, user, start, end, j - i + 1,
                               f"{j-i+1} failed logons in {p['window_minutes']} min{note}"))
    return out


def s02_off_hours(events, cfg):
    wh = cfg["working_hours"]
    groups = defaultdict(list)
    for e in events:
        if e["action"] == "LOGON" and e["rc"] == 0 and e["user"] not in cfg["service_accounts"]:
            off = e["ts"].weekday() not in wh["working_days"] or not (wh["start"] <= e["ts"].hour < wh["end"])
            if off:
                groups[(e["user"], e["ts"].date())].append(e["ts"])
    return [finding("S02", "MEDIUM", u, min(t), max(t), len(t),
                    f"{len(t)} logon(s) outside working hours ({wh['start']}h-{wh['end']}h, Mon-Fri)")
            for (u, _d), t in groups.items()]


def s03_unauthorized_records(events, cfg):
    sens, matrix = set(cfg["sensitive_tables"]), cfg["access_matrix"]
    out, denied, outside = [], defaultdict(list), defaultdict(list)
    for e in events:
        if e["fga"] or e["schema"] != "HC" or e["action"] not in ("SELECT", "UPDATE", "DELETE"):
            continue
        if e["user"] in cfg["service_accounts"]:
            continue
        if e["rc"] in cfg["denied_return_codes"]:
            denied[(e["user"], e["obj"])].append(e)
        elif e["rc"] == 0 and e["obj"] in sens and e["obj"] not in matrix.get(e["user"], []):
            outside[(e["user"], e["obj"])].append(e)
    for (u, obj), evs in denied.items():
        out.append(finding("S03", "HIGH", u, evs[0]["ts"], evs[-1]["ts"], len(evs),
                           f"{len(evs)} DENIED attempt(s) on HC.{obj} (ORA-{evs[0]['rc']:05d})"))
    for (u, obj), evs in outside.items():
        out.append(finding("S03", "HIGH", u, evs[0]["ts"], evs[-1]["ts"], len(evs),
                           f"{len(evs)} successful access(es) to HC.{obj} not allowed by the access matrix"))
    return out


def s04_bulk_select(events, cfg):
    p = cfg["s04_bulk_select"]
    window = timedelta(minutes=p["window_minutes"])
    by_user = defaultdict(list)
    for e in events:                                       # only business data: filters dictionary noise
        if (not e["fga"] and e["action"] == "SELECT" and e["schema"] == "HC"
                and e["user"] not in cfg["service_accounts"]):
            by_user[e["user"]].append(e["ts"])
    out = []
    for user, ts in by_user.items():
        for i, j in sliding_bursts(ts, p["threshold"], window):
            out.append(finding("S04", "HIGH", user, ts[i], ts[j], j - i + 1,
                               f"{j-i+1} SELECT on HC objects in {p['window_minutes']} min "
                               f"(threshold {p['threshold']}): possible data extraction"))
    return out


def s05_privileged_ops(events, cfg):
    actions, dbas = set(cfg["privileged_actions"]), set(cfg["dba_accounts"])
    out = []
    for e in events:
        if e["action"] in actions:
            legit = e["user"] in dbas
            sev = "LOW" if legit else "HIGH"
            who = "authorized DBA account" if legit else "NOT an authorized DBA account"
            out.append(finding("S05", sev, e["user"], e["ts"], e["ts"], 1,
                               f"{e['action']} by {who}: {e.get('sql_text') or e['obj'] or '-'}"))
    return out


RULES = [s01_failed_logons, s02_off_hours, s03_unauthorized_records, s04_bulk_select, s05_privileged_ops]


def add_evidence(findings, events):
    """Attach the SQL text captured by FGA (if any) to S03/S04 findings."""
    fga = defaultdict(list)
    for e in events:
        if e["fga"] and e.get("sql_text"):
            fga[e["user"]].append(e)
    for f in findings:
        if f["rule"] in ("S03", "S04"):
            lo = datetime.strptime(f["first_event"], "%Y-%m-%d %H:%M:%S") - timedelta(seconds=5)
            hi = datetime.strptime(f["last_event"], "%Y-%m-%d %H:%M:%S") + timedelta(seconds=5)
            hit = next((e for e in fga[f["user"]] if lo <= e["ts"] <= hi), None)
            f["evidence_sql"] = hit["sql_text"] if hit else ""
    return findings


def run_detection(events, cfg):
    findings = [f for rule in RULES for f in rule(events, cfg)]
    add_evidence(findings, events)
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["first_event"]))
    return findings


def write_findings(findings, n_events, source, out_dir, t0, elapsed):
    os.makedirs(out_dir, exist_ok=True)
    base = os.path.join(out_dir, "findings_" + t0.strftime("%Y%m%d_%H%M%S"))
    fields = ["rule", "severity", "user", "first_event", "last_event", "event_count", "detail", "evidence_sql"]
    with open(base + ".csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(findings)
    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump({"source": source, "events_analysed": n_events,
                   "duration_s": elapsed, "findings": findings}, f, indent=2)
    return base


# --------------------------------------------------------------------- CLI
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv_file")
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    ap.add_argument("--out", default="reports")
    a = ap.parse_args()
    if not os.path.exists(a.csv_file):
        print("ERROR: file not found:", a.csv_file)
        return 1
    with open(a.config, encoding="utf-8") as f:
        cfg = json.load(f)

    t0 = datetime.now()
    events = load_events(a.csv_file)
    findings = run_detection(events, cfg)
    elapsed = (datetime.now() - t0).total_seconds()

    base = write_findings(findings, len(events), a.csv_file, a.out, t0, elapsed)

    print(f"Events analysed : {len(events)}  ({elapsed:.3f}s)")
    print(f"Findings        : {len(findings)}")
    print(f"{'RULE':<5}{'SEVERITY':<10}{'USER':<14}{'COUNT':>6}  DETAIL")
    for f_ in findings:
        print(f"{f_['rule']:<5}{f_['severity']:<10}{f_['user']:<14}{f_['event_count']:>6}  {f_['detail']}")
    print("Report written  :", base + ".csv / .json")
    return 2 if any(SEVERITY_ORDER[f["severity"]] >= 3 for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
