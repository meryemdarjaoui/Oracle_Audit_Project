"""Week 3 - Oracle -> Python integration in ONE command.

    python Python/run_end_to_end.py --days 1                  # export from Oracle, validate, detect, alert, dashboard
    python Python/run_end_to_end.py --skip-export --csv exports/audit_synthetic.csv     # no Oracle needed
    python Python/run_end_to_end.py --days 1 --connect "/ as sysdba"

Steps
  1. EXPORT   sqlplus runs SQL/03_export_audit.sql (DBA_AUDIT_TRAIL + DBA_FGA_AUDIT_TRAIL -> CSV)
  2. ARCHIVE  the CSV is copied to exports/audit_export_<timestamp>.csv. Each run gets its own file, so
              the SHA-256 seal of an older export never conflicts with a new one (no false 'TAMPERED').
  3. VALIDATE Python/validate_audit_csv.py (data contract)
  4. PIPELINE Python/run_pipeline.py (seal -> detect S01-S05 -> alerts -> dashboard)
Exit code: 0 clean | 2 HIGH/CRITICAL findings | 3 evidence tampered | 1 error
"""
import argparse, os, shutil, stat, subprocess, sys
from datetime import datetime

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.chdir(ROOT)                                    # all project paths are relative to the root
sys.path.insert(0, os.path.join(ROOT, "Python"))
WORK = os.path.join("exports", "audit_export.csv")  # file written by SQL/03_export_audit.sql


def step(n, title):
    print(f"\n=== [{n}/4] {title} " + "=" * max(3, 60 - len(title)))


def export(days, connect):
    exe = shutil.which("sqlplus")
    if not exe:
        print("ERROR: sqlplus not found in PATH. Install the Oracle client / add it to PATH,")
        print("       or export manually and rerun with:  --skip-export --csv <file>")
        return False
    if os.path.exists(WORK):
        os.chmod(WORK, stat.S_IREAD | stat.S_IWRITE)    # a previous run may have left it read-only
    cmd = [exe, "-S", connect, "@SQL/03_export_audit.sql", str(days)]
    print("Running:", " ".join(f'"{c}"' if " " in c else c for c in cmd))
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0 or "ORA-" in r.stdout or "SP2-" in r.stdout:
        print((r.stdout + r.stderr).strip()[-1500:])
        print("ERROR: export failed (see Oracle message above).")
        return False
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--days", type=int, default=1, help="days of audit trail to export (default 1)")
    ap.add_argument("--connect", default="/ as sysdba", help='sqlplus connection (default "/ as sysdba")')
    ap.add_argument("--skip-export", action="store_true", help="do not call Oracle, use --csv")
    ap.add_argument("--csv", help="CSV to analyse when --skip-export is used")
    ap.add_argument("--since", help='analyse only events since "YYYY-MM-DD HH:MM:SS"')
    ap.add_argument("--since-file", help="same, read from a file (e.g. exports/sim_start.txt)")
    a = ap.parse_args()

    step(1, "EXPORT from Oracle" if not a.skip_export else "EXPORT skipped")
    if a.skip_export:
        if not a.csv or not os.path.exists(a.csv):
            print("ERROR: --skip-export needs an existing --csv file")
            return 1
        target = a.csv
    else:
        if not export(a.days, a.connect):
            return 1
        if not os.path.exists(WORK) or sum(1 for _ in open(WORK, encoding="utf-8", errors="ignore")) < 2:
            print("ERROR: the export is empty (no audit event in the last", a.days, "day(s)).")
            return 1
        step(2, "ARCHIVE the export")
        target = os.path.join("exports", f"audit_export_{datetime.now():%Y%m%d_%H%M%S}.csv")
        shutil.copyfile(WORK, target)
        print("Saved as", target)

    step(3, "VALIDATE data contract")
    if subprocess.run([sys.executable, os.path.join("Python", "validate_audit_csv.py"), target]).returncode != 0:
        print("ERROR: the CSV does not respect the data contract.")
        return 1

    step(4, "PIPELINE seal -> detect -> alert -> dashboard")
    import run_pipeline
    return run_pipeline.main(target, run_pipeline.parse_since(a.since, a.since_file))


if __name__ == "__main__":
    sys.exit(main())
