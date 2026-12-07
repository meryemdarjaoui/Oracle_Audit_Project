# Oracle Database Auditing & Detection of Sensitive Activities (Healthcare)

Oracle 19c EE (PDB `ORCLPDB`) - Traditional Auditing + FGA -> SQL export (CSV) -> Python detection engine (S01-S05) -> alerts & dashboard.
All data are test / synthetic data.

## Project status
| Week | Topic | Status |
|---|---|---|
| 1 | Requirements, design, audit review | done (`Documents/`, `Evidence/week1/`) |
| 2 | Audit configuration, SQL export, Python detection, alerting | done (`SQL/00-06`, `Python/`, `Evidence/week2/`) |
| 3 | Integration and testing: real simulation, verification, performance | done on Oracle: 5/5 scenarios detected (`SQL/07`, `tests/`, `Evidence/week3/`); FGA evidence for S04 being re-checked |
| 4 | Report, presentation, final demo | to do |

## Structure
```
Oracle_Audit_Project/
├── README.md
├── Documents/            Week 1 design documents + week3_runbook.md
├── SQL/
│   ├── 00_setup_hc_schema.sql ... 06_retention.sql     (Week 2)
│   ├── 07_simulate_scenarios.sql                       (Week 3: real S01-S05 simulation)
│   └── week1/export_audit.sql                          (Week 1 export, kept for history)
├── Python/               detection engine, alerting, dashboard, evidence protection
│   ├── config/rules.json   thresholds and access matrix
│   └── run_pipeline.py / run_end_to_end.py
├── tests/                synthetic data, detection test, verification, benchmark
├── exports/              CSV exports + manifest.sha256 (SHA-256 seal)
├── reports/              findings (generated), dashboard.html, week3_verification.md
├── logs/                 alerts (generated)
└── Evidence/
    ├── week1/            screenshots + audit_review.txt
    ├── week2/            screenshots + SQL*Plus logs
    └── week3/            simulation log + screenshots
```

## Prerequisites
Oracle 19c, SQL*Plus, Python 3.8+ (standard library only), Git.

## Usage
```
# Setup (Week 2) - run as SYSDBA in ORCLPDB
sqlplus / as sysdba
SQL> ALTER SESSION SET CONTAINER=ORCLPDB;
SQL> @SQL/00_setup_hc_schema.sql
SQL> @SQL/01_audit_setup.sql
SQL> @SQL/04_fga_policies.sql
SQL> @SQL/05_audit_security.sql

# Detection on an existing CSV
python Python/validate_audit_csv.py exports/audit_export.csv
python Python/run_pipeline.py exports/audit_export.csv     # seal -> detect -> alert -> dashboard
python tests/test_detection.py                              # synthetic test: 5/5, 0 false positive

# Week 3: simulation, integration, verification, performance
sqlplus / as sysdba @SQL/07_simulate_scenarios.sql          # outside Mon-Fri 08h-18h
python Python/run_end_to_end.py --days 1                    # export from Oracle + full pipeline
python tests/verify_simulation.py exports/audit_export_<timestamp>.csv --since-file exports/sim_start.txt
python tests/benchmark.py
```
Details and expected evidence: `Documents/week3_runbook.md`.

## Results
| Test | Result |
|---|---|
| Synthetic data (`tests/test_detection.py`) | 5/5 detected, 0 false positive |
| Real Oracle simulation, run 1 | 4/5: S05 (CREATE USER by a non-DBA) missing from the export |
| Real Oracle simulation, run 2 (06/12/2026) | 5/5 detected, precision 100 %, 0 false positive (`Evidence/week3/W3_03_verification.png`) |
| Performance (`tests/benchmark.py`) | 500 000 events analysed in 0.36 s; S01 optimised from 98 s to 0.03 s on a brute-force campaign |

## Scenarios
S01 failed logons burst | S02 off-hours logon | S03 unauthorized access to medical records |
S04 abnormal SELECT volume | S05 privileged operations by a non-DBA account.
Thresholds are in `Python/config/rules.json`.

## Security
- No passwords in the repository: scripts prompt for them (`ACCEPT ... HIDE`) or use OS authentication (`/ as sysdba`).
- Exports are sealed (SHA-256 + read-only) to detect tampering; every export gets its own timestamped file.
- Alerts are written to `logs/alerts.log` (de-duplicated); set `ALERT_WEBHOOK_URL` for webhook delivery.
