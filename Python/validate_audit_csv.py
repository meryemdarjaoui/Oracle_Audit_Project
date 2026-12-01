"""Validate an audit CSV export against the data contract (no external library needed).

Run from the project root (Windows PowerShell):
    python Python\validate_audit_csv.py                  # looks in exports\audit_sample.csv, then Evidence\audit_review.csv
    python Python\validate_audit_csv.py path\to\file.csv

Exit code 0 = RESULT: OK, 1 = problem.
"""
import csv
import os
import sys
from collections import Counter
from datetime import datetime

CONTRACT = [
    "event_timestamp", "dbusername", "action_name", "object_schema", "object_name",
    "sql_text", "return_code", "userhost", "os_username", "client_program_name",
    "unified_audit_policies",
]
# Without these four fields an investigation is impossible: they must be 100 % filled.
CRITICAL = ["event_timestamp", "dbusername", "action_name", "return_code"]

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
DEFAULTS = [
    os.path.join(ROOT, "exports", "audit_sample.csv"),
    os.path.join(ROOT, "Evidence", "audit_review.csv"),
]


def find_file():
    if len(sys.argv) > 1:
        return os.path.abspath(sys.argv[1]), [os.path.abspath(sys.argv[1])]
    for p in DEFAULTS:
        if os.path.exists(p):
            return p, DEFAULTS
    return None, DEFAULTS


def read_rows(path):
    """SQL*Plus on Windows may write cp1252/cp850 instead of UTF-8: try several encodings."""
    for enc in ("utf-8-sig", "cp1252", "cp850"):
        try:
            with open(path, newline="", encoding=enc) as f:
                return [r for r in csv.reader(f) if any(c.strip() for c in r)]
        except UnicodeDecodeError:
            continue
    print("RESULT: ERROR - cannot decode the file (encoding)")
    sys.exit(1)


def main():
    print("Starting CSV validation...")
    path, searched = find_file()
    if path is None or not os.path.exists(path):
        print("RESULT: ERROR - CSV file not found. Looked in:")
        for p in searched:
            print("  -", p)
        for folder in ("exports", "Evidence"):
            d = os.path.join(ROOT, folder)
            print(f"Content of {folder}:", os.listdir(d) if os.path.isdir(d) else "(folder missing)")
        return 1

    rows = read_rows(path)
    print("File:", path)
    if len(rows) < 2:
        print("RESULT: ERROR - CSV is empty (did you run SPOOL OFF? is the WHERE filter too strict?)")
        return 1

    header = [h.strip().lower() for h in rows[0]]
    data = rows[1:]
    ok = True

    missing = [c for c in CONTRACT if c not in header]
    if missing:
        print("RESULT: ERROR - missing columns:", missing)
        print("Columns found:", header)
        return 1

    idx = {c: header.index(c) for c in CONTRACT}

    def val(row, col):
        i = idx[col]
        return row[i].strip() if i < len(row) else ""

    print("Number of records:", len(data))

    bad_ts = 0
    stamps = []
    for r in data:
        try:
            stamps.append(datetime.strptime(val(r, "event_timestamp"), "%Y-%m-%d %H:%M:%S"))
        except ValueError:
            bad_ts += 1
    if stamps:
        print(f"Period: {min(stamps)} -> {max(stamps)}")
    print("Invalid timestamps:", bad_ts)
    ok &= bad_ts == 0

    print("\nCompleteness per column (% filled):")
    for c in CONTRACT:
        pct = 100 * sum(1 for r in data if val(r, c)) / len(data)
        fail = c in CRITICAL and pct < 100
        ok &= not fail
        print(f"  {c:<24}{pct:6.1f} %  {'CRITICAL' if c in CRITICAL else ''}{'  <-- FAIL' if fail else ''}")

    print("\nUsers  :", dict(Counter(val(r, "dbusername") for r in data).most_common(6)))
    print("Actions:", dict(Counter(val(r, "action_name") for r in data).most_common(8)))
    print("Return codes:", dict(Counter(val(r, "return_code") for r in data).most_common(6)))

    print("\nRESULT:", "OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
