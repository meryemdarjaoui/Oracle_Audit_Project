# Week 3 - Verification of the simulated scenarios

- Source: `audit_export_20261219_013111.csv` | events analysed: 77 (since 2026-12-19 01:26:24)
- Detection time: 0.2 ms | findings (excluding LOW): 7

| Scenario | User | Simulated action | Severity | Result | Note |
|---|---|---|---|---|---|
| S01 | RH_ADMIN | 4 failed logons then a successful one | CRITICAL | **PASS** |  |
| S02 | INF_BENALI | logon outside Mon-Fri 08h-18h | MEDIUM | **PASS** |  |
| S03 | INF_BENALI | denied access to HC.DOSSIERS_MEDICAUX | HIGH | **PASS** |  |
| S04 | DR_ALAMI | 30 SELECT on HC.PATIENTS in < 10 min | HIGH | **PASS** | 30 events, FGA SQL evidence attached |
| S05 | RH_ADMIN | CREATE USER by a non-DBA account | HIGH | **PASS** |  |

**Recall 100%** (5/5) | **Precision 100%** | false positives: 0 | S02 side effects (off-hours run): 2
