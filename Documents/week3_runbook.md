# Week 3 - Integration and Testing (runbook)

| Task (project planning) | Deliverable | Command |
|---|---|---|
| Integrate Oracle auditing with Python | `Python/run_end_to_end.py` | `python Python/run_end_to_end.py --days 1` |
| Simulate the five suspicious scenarios | `SQL/07_simulate_scenarios.sql` | `sqlplus / as sysdba @SQL/07_simulate_scenarios.sql` |
| Verify detection results | `tests/verify_simulation.py` -> `reports/week3_verification.md` | see step 3 below |
| Evaluate performance and improve detection | `tests/benchmark.py` + S01 optimisation in `Python/detect_suspicious.py` | `python tests/benchmark.py` |

## Run order (real Oracle)
1. `mkdir Evidence\week3` (once), then **run the simulation outside Mon-Fri 08h-18h** (evening / weekend) so that S02 fires:
   `sqlplus / as sysdba @SQL/07_simulate_scenarios.sql` -> asks 4 hidden passwords, writes `Evidence/week3/W3_01_simulation.log` and `exports/sim_start.txt`.
2. Export + analyse in one command: `python Python/run_end_to_end.py --days 1`
   (each run is archived as `exports/audit_export_<timestamp>.csv` and sealed with SHA-256).
3. Verify: `python tests/verify_simulation.py exports/audit_export_<timestamp>.csv --since-file exports/sim_start.txt`
4. Performance: `python tests/benchmark.py`

Without Oracle (dry run): `python tests/verify_simulation.py exports/audit_synthetic.csv`

## Performance results (Python 3.12, synthetic data, before -> after the S01 fix)
| Test | Before | After |
|---|---|---|
| 500 000 events, 5 scenarios | - | 0.61 s (~0.8 M events/s), 5/5 detected, 0 false positive |
| S01, 200 k events + 200 brute-force bursts | 5.5 s | 0.03 s |
| S01, 200 k events + 1 000 bursts | 30.6 s | 0.03 s |
| S01, 200 k events + 3 000 bursts | 98.3 s | 0.07 s |

Cause: for every burst of failed logons, S01 scanned **all** events to look for a successful logon afterwards (O(bursts x events)).
Fix: successful logons are indexed per user once and searched with `bisect` (O(log n)). Findings are identical before/after (checked on 300 bursts).
To reproduce "before" on your PC: `git stash` -> `python tests/benchmark.py` -> `git stash pop`.

## Evidence to capture (Evidence/week3/)
- `W3_01_simulation.png` : end of the simulation (ORA-01017 x4, ORA-00942 x2, user BACKDOOR created then dropped)
- `W3_02_end_to_end.png` : `run_end_to_end.py` (4 steps, alerts)
- `W3_03_verification.png` : table 5/5 PASS, recall/precision
- `W3_04_dashboard.png` : `reports/dashboard.html`
- `W3_05_benchmark.png` : `tests/benchmark.py` output (+ the "before" run)
- `W3_06_dba_audit_trail_sim.png` : DBA_AUDIT_TRAIL rows of the simulation (HC objects + CREATE USER)

## Known limits (to mention in the report)
- S02 depends on **when** the simulation runs (rule: Mon-Fri 08h-18h); other simulated users' off-hours logons are reported as S02 side effects, not false positives.
- SYSDBA actions are not in DBA_AUDIT_TRAIL (audit_sys_operations=FALSE) -> the cleanup steps run as SYS are invisible, by design.
- Detection thresholds (S01: 3 failures/10 min, S04: 20 SELECT/10 min) are tuned on synthetic data; re-tune on real traffic in Week 4.

## Real run log
| Run | Events analysed | Result |
|---|---|---|
| 1 (05/12/2026) | 46 | 4/5 - S05 not detected: no CREATE USER row in the export |
| 2 (06/12/2026 23:31) | 47 | 5/5, precision 100 %, S02 side effects: 2 (off-hours run) |

Open point: S04 reports "no FGA evidence" (no `FGA_PATIENTS_CIN` row in the export). `07_simulate_scenarios.sql` now
reads `cin, nom` without filter so that the policy fires every time. Check after a new run:
```
SELECT db_user, policy_name, TO_CHAR(timestamp,'HH24:MI:SS') t, SUBSTR(sql_text,1,50) FROM dba_fga_audit_trail WHERE timestamp > SYSDATE-1/24;
SELECT policy_name, enabled FROM dba_audit_policies WHERE object_schema='HC';
```
If the policies are disabled: `@SQL/04_fga_policies.sql`.
