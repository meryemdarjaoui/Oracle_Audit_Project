-- =====================================================================
-- 07_simulate_scenarios.sql (Week 3) - REAL simulation of S01..S05 in Oracle
-- Run from the project root as SYSDBA (it connects as the 3 business users itself):
--     mkdir Evidence\week3        (once)
--     sqlplus / as sysdba @SQL/07_simulate_scenarios.sql
-- Passwords are PROMPTED (hidden): nothing sensitive is stored in the repository.
-- The script also (re)sets the 3 lab accounts to the typed passwords, so a typo can never break S01/S05.
--
-- Prerequisites: 00 (users + HC schema), 01 (audit options), 04 (FGA) already executed.
-- S02 (off-hours) is only triggered if you run this script OUTSIDE Mon-Fri 08h-18h
-- (evening, night or weekend). During working hours S02 will NOT fire: that is expected.
--
-- Afterwards:
--     sqlplus / as sysdba @SQL/03_export_audit.sql 1
--     python tests/verify_simulation.py exports/audit_export.csv --since-file exports/sim_start.txt
-- =====================================================================
SET ECHO OFF VERIFY OFF FEEDBACK ON DEFINE ON TERMOUT ON LINESIZE 200 PAGESIZE 100
-- ECHO stays OFF on purpose: the log must never contain the CONNECT lines with passwords.
WHENEVER SQLERROR CONTINUE

ACCEPT dr_pwd  CHAR PROMPT 'Password for DR_ALAMI   : ' HIDE
ACCEPT inf_pwd CHAR PROMPT 'Password for INF_BENALI : ' HIDE
ACCEPT rh_pwd  CHAR PROMPT 'Password for RH_ADMIN   : ' HIDE
ACCEPT bd_pwd  CHAR PROMPT 'Throw-away password for the test user BACKDOOR : ' HIDE

PROMPT ===== Lab accounts: set their passwords to the ones just typed and unlock them
PROMPT       (guarantees that the 'successful' logons below use the right password)
CONNECT / AS SYSDBA
ALTER SESSION SET CONTAINER=ORCLPDB;
ALTER USER DR_ALAMI   IDENTIFIED BY "&dr_pwd"  ACCOUNT UNLOCK;
ALTER USER INF_BENALI IDENTIFIED BY "&inf_pwd" ACCOUNT UNLOCK;
ALTER USER RH_ADMIN   IDENTIFIED BY "&rh_pwd"  ACCOUNT UNLOCK;

PROMPT ===== 0) Start marker (used by the verification script to ignore older events)
-- NB: SQL*Plus allows ONE spool at a time (a new SPOOL closes the previous one), so the marker file
-- is written first and the evidence log is opened right after it.
SET HEADING OFF FEEDBACK OFF PAGESIZE 0
SPOOL exports/sim_start.txt
SELECT TO_CHAR(SYSDATE,'YYYY-MM-DD HH24:MI:SS') FROM dual;
SPOOL OFF
SET HEADING ON FEEDBACK ON PAGESIZE 100

SPOOL Evidence/week3/W3_01_simulation.log
PROMPT ===== Lab accounts: passwords aligned with the typed ones and unlocked (done before the marker)
SELECT TO_CHAR(SYSDATE,'DY DD/MM/YYYY HH24:MI:SS') AS simulation_start FROM dual;

-- cleanup of a previous run (error ignored if the user does not exist)
DROP USER BACKDOOR CASCADE;

PROMPT ===== S01 - Brute force: 4 failed logons on RH_ADMIN in a few seconds, then a SUCCESSFUL one
CONNECT RH_ADMIN/"bad_password_1"@localhost:1521/ORCLPDB
CONNECT RH_ADMIN/"bad_password_2"@localhost:1521/ORCLPDB
CONNECT RH_ADMIN/"bad_password_3"@localhost:1521/ORCLPDB
CONNECT RH_ADMIN/"bad_password_4"@localhost:1521/ORCLPDB
CONNECT RH_ADMIN/"&rh_pwd"@localhost:1521/ORCLPDB
SHOW USER
SELECT COUNT(*) AS medecins_visibles FROM HC.MEDECINS;

PROMPT ===== S02 - Off-hours logon: INF_BENALI (only detected outside Mon-Fri 08h-18h)
CONNECT INF_BENALI/"&inf_pwd"@localhost:1521/ORCLPDB
SHOW USER
SELECT COUNT(*) AS patients_visibles FROM HC.PATIENTS;

PROMPT ===== S03 - Unauthorized access: INF_BENALI reads medical records (ORA-00942 expected, twice)
SELECT COUNT(*) FROM HC.DOSSIERS_MEDICAUX;
SELECT diagnostic, traitement FROM HC.DOSSIERS_MEDICAUX;

PROMPT ===== S04 - Abnormal volume: DR_ALAMI runs 30 SELECT on patient identities (CIN column -> FGA evidence)
CONNECT DR_ALAMI/"&dr_pwd"@localhost:1521/ORCLPDB
SHOW USER
-- Plain column list + no filter: every execution processes the 3 rows, so the FGA policy
-- FGA_PATIENTS_CIN fires each time (an aggregate such as COUNT(cin) or a filter returning 0 rows may not).
BEGIN
  FOR i IN 1..30 LOOP
    FOR r IN (SELECT cin, nom FROM HC.PATIENTS) LOOP
      NULL;
    END LOOP;
  END LOOP;
END;
/

PROMPT ===== S05 - Privilege abuse: a NON-DBA account creates a user (temporary grant, cleaned up below)
CONNECT / AS SYSDBA
ALTER SESSION SET CONTAINER=ORCLPDB;
GRANT CREATE USER TO RH_ADMIN;
CONNECT RH_ADMIN/"&rh_pwd"@localhost:1521/ORCLPDB
CREATE USER BACKDOOR IDENTIFIED BY "&bd_pwd";

PROMPT ===== Cleanup (SYS actions = authorized DBA -> LOW severity, not an alert)
CONNECT / AS SYSDBA
ALTER SESSION SET CONTAINER=ORCLPDB;
DROP USER BACKDOOR CASCADE;
REVOKE CREATE USER FROM RH_ADMIN;

PROMPT ===== End marker
SELECT TO_CHAR(SYSDATE,'DY DD/MM/YYYY HH24:MI:SS') AS simulation_end FROM dual;
SPOOL OFF

PROMPT
PROMPT Simulation finished. Next:
PROMPT   sqlplus / as sysdba @SQL/03_export_audit.sql 1
PROMPT   python tests/verify_simulation.py exports/audit_export.csv --since-file exports/sim_start.txt
