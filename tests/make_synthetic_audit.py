"""Generate a SYNTHETIC audit CSV (normal activity + 5 injected incidents) and its ground truth.
Used to test the detection engine before real incidents are simulated in Oracle (Week 3).
    python tests/make_synthetic_audit.py exports/audit_synthetic.csv
"""
import csv, json, random, sys
from datetime import datetime, timedelta

COLS = ["event_timestamp","dbusername","action_name","object_schema","object_name","sql_text",
        "return_code","userhost","os_username","client_program_name","unified_audit_policies"]
random.seed(42)
rows = []

def add(ts, user, action, obj="", rc=0, schema=None, sql=""):
    schema = "HC" if schema is None and obj else (schema or "")
    rows.append([ts.strftime("%Y-%m-%d %H:%M:%S"), user, action, schema, obj, sql, rc,
                 "WORKGROUP\\HOST1", "HOST1\\user", "", ""])

base = datetime(2026, 12, 1, 0, 0, 0)                       # Tuesday
# --- normal activity (3 working days, working hours) ---
users = {"DR_ALAMI": ["PATIENTS","DOSSIERS_MEDICAUX","CONSULTATIONS","MEDECINS"],
         "INF_BENALI": ["PATIENTS","CONSULTATIONS"], "RH_ADMIN": ["MEDECINS"]}
for d in range(3):
    for u, tabs in users.items():
        for _ in range(4):
            t = base + timedelta(days=d, hours=random.randint(8,16), minutes=random.randint(0,59))
            add(t, u, "LOGON")
            for _ in range(random.randint(2,6)):
                t += timedelta(seconds=random.randint(20,300))
                add(t, u, "SELECT", random.choice(tabs))
            add(t + timedelta(minutes=1), u, "LOGOFF")
# --- S01: 5 failed logons in 3 min on RH_ADMIN, then success ---
t = base + timedelta(days=1, hours=14, minutes=5)
for k in range(5): add(t + timedelta(seconds=40*k), "RH_ADMIN", "LOGON", rc=1017)
add(t + timedelta(minutes=4), "RH_ADMIN", "LOGON")
# --- S02: INF_BENALI logon at 02:17 on a Wednesday ---
add(base + timedelta(days=1, hours=2, minutes=17), "INF_BENALI", "LOGON")
# --- S03: INF_BENALI denied on DOSSIERS_MEDICAUX (ORA-00942) ---
t = base + timedelta(days=2, hours=10)
for k in range(2): add(t + timedelta(seconds=30*k), "INF_BENALI", "SELECT", "DOSSIERS_MEDICAUX", rc=942)
# --- S04: DR_ALAMI 60 SELECT in 5 minutes ---
t = base + timedelta(days=2, hours=15)
for k in range(60):
    add(t + timedelta(seconds=5*k), "DR_ALAMI", "SELECT", "PATIENTS")
    # the same access is also recorded by the FGA policy (with SQL text) -> must NOT double the count
    rows.append([(t + timedelta(seconds=5*k)).strftime("%Y-%m-%d %H:%M:%S"), "DR_ALAMI", "SELECT", "HC", "PATIENTS",
                 "SELECT cin, nom FROM hc.patients", 0, "WORKGROUP\\HOST1", "HOST1\\user", "", "FGA_PATIENTS_CIN"])
# --- S05: RH_ADMIN CREATE USER + GRANT ---
t = base + timedelta(days=2, hours=16)
add(t, "RH_ADMIN", "CREATE USER", sql="CREATE USER BACKDOOR IDENTIFIED BY ***")
add(t + timedelta(seconds=20), "RH_ADMIN", "SYSTEM GRANT", sql="GRANT DBA TO BACKDOOR")

rows.sort(key=lambda r: r[0])
out = sys.argv[1] if len(sys.argv) > 1 else "exports/audit_synthetic.csv"
with open(out, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f, quoting=csv.QUOTE_ALL); w.writerow(COLS); w.writerows(rows)
json.dump({"expected": {"S01": "RH_ADMIN", "S02": "INF_BENALI", "S03": "INF_BENALI",
                        "S04": "DR_ALAMI", "S05": "RH_ADMIN"}},
          open(out.replace(".csv", "_truth.json"), "w"), indent=2)
print(f"{len(rows)} synthetic events written to {out}")
