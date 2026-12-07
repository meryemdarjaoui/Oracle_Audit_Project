"""Week 3 - verify that the detection engine found the 5 scenarios simulated in Oracle.

    python tests/verify_simulation.py exports/audit_export.csv --since-file exports/sim_start.txt
    python tests/verify_simulation.py exports/audit_export.csv --since "2026-12-05 14:30:00"
    python tests/verify_simulation.py exports/audit_synthetic.csv            # dry run on synthetic data

Compares the findings with what SQL/07_simulate_scenarios.sql injected, prints PASS/FAIL per
scenario + precision / recall, and writes reports/week3_verification.md (evidence for the report).
Exit code: 0 = 5/5 detected and no false positive, 1 otherwise.
"""
import argparse, json, os, re, sys, time
from datetime import datetime

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "Python"))
import detect_suspicious as d

# scenario -> (user, minimum severity, what we check in addition)
EXPECTED = {
    "S01": ("RH_ADMIN",   "CRITICAL", "4 failed logons then a successful one"),
    "S02": ("INF_BENALI", "MEDIUM",   "logon outside Mon-Fri 08h-18h"),
    "S03": ("INF_BENALI", "HIGH",     "denied access to HC.DOSSIERS_MEDICAUX"),
    "S04": ("DR_ALAMI",   "HIGH",     "30 SELECT on HC.PATIENTS in < 10 min"),
    "S05": ("RH_ADMIN",   "HIGH",     "CREATE USER by a non-DBA account"),
}
SIM_USERS = {"RH_ADMIN", "INF_BENALI", "DR_ALAMI"}
RANK = d.SEVERITY_ORDER


def read_since(args):
    if args.since:
        return datetime.strptime(args.since, "%Y-%m-%d %H:%M:%S")
    if args.since_file:
        txt = open(args.since_file, encoding="utf-8", errors="ignore").read()
        m = re.search(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", txt)
        if not m:
            sys.exit("ERROR: no timestamp found in " + args.since_file)
        return datetime.strptime(m.group(0), "%Y-%m-%d %H:%M:%S")
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv")
    ap.add_argument("--since")
    ap.add_argument("--since-file")
    ap.add_argument("--out", default=os.path.join(ROOT, "reports", "week3_verification.md"))
    args = ap.parse_args()

    since = read_since(args)
    cfg = json.load(open(d.DEFAULT_CONFIG, encoding="utf-8"))
    events = d.load_events(args.csv)
    if since:
        events = [e for e in events if e["ts"] >= since]
    t0 = time.perf_counter()
    findings = d.run_detection(events, cfg)
    elapsed = time.perf_counter() - t0
    real = [f for f in findings if f["severity"] != "LOW"]          # LOW = authorized DBA activity

    rows, tp = [], 0
    for sc, (user, min_sev, what) in EXPECTED.items():
        hits = [f for f in real if f["rule"] == sc and f["user"] == user]
        best = max(hits, key=lambda f: RANK[f["severity"]]) if hits else None
        ok = bool(best) and RANK[best["severity"]] >= RANK[min_sev]
        note = ""
        if sc == "S02" and not best:
            note = "not triggered: was the simulation run during working hours?"
        if sc == "S04" and best:
            note = f"{best['event_count']} events" + (", FGA SQL evidence attached" if best.get("evidence_sql") else ", no FGA evidence")
        if sc == "S01" and best and best["severity"] != "CRITICAL":
            note = "no successful logon found after the failures"
        tp += ok
        rows.append((sc, user, what, best["severity"] if best else "-", "PASS" if ok else "FAIL", note))

    expected_keys = {(sc, u) for sc, (u, _, _) in EXPECTED.items()}
    extras = {(f["rule"], f["user"]) for f in real} - expected_keys
    # Running the simulation outside working hours makes EVERY simulated logon off-hours: S02 for the
    # other simulated users is a correct detection (side effect), not a false positive.
    side = {x for x in extras if x[0] == "S02" and x[1] in SIM_USERS}
    fp = sorted(extras - side)
    recall = tp / len(EXPECTED)
    precision = tp / (tp + len(fp)) if (tp + len(fp)) else 0.0

    lines = ["# Week 3 - Verification of the simulated scenarios", "",
             f"- Source: `{os.path.basename(args.csv)}` | events analysed: {len(events)}"
             + (f" (since {since})" if since else ""),
             f"- Detection time: {elapsed * 1000:.1f} ms | findings (excluding LOW): {len(real)}", "",
             "| Scenario | User | Simulated action | Severity | Result | Note |", "|---|---|---|---|---|---|"]
    lines += [f"| {a} | {b} | {c} | {s} | **{r}** | {n} |" for a, b, c, s, r, n in rows]
    lines += ["", f"**Recall {recall:.0%}** ({tp}/{len(EXPECTED)}) | **Precision {precision:.0%}** | "
                  f"false positives: {len(fp)} | S02 side effects (off-hours run): {len(side)}"]
    if fp:
        lines += ["", "False positives to analyse (tune `Python/config/rules.json`):"] + [f"- {r} / {u}" for r, u in fp]
    report = "\n".join(lines) + "\n"
    print(report)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    open(args.out, "w", encoding="utf-8").write(report)
    print("Report written:", os.path.relpath(args.out, ROOT))
    return 0 if tp == len(EXPECTED) and not fp else 1


if __name__ == "__main__":
    sys.exit(main())
