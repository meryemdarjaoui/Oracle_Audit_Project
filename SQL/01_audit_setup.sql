-- =====================================================================
-- 01_audit_setup.sql  (Week 2)  -  Run as SYSDBA inside the PDB (ORCLPDB)
--   sqlplus / as sysdba
--   SQL> ALTER SESSION SET CONTAINER=ORCLPDB;
--   SQL> @SQL/01_audit_setup.sql
-- Goal: complete Traditional Auditing so that scenarios S01..S05 are detectable.
-- =====================================================================
SET ECHO ON FEEDBACK ON

-- 0) Capture the SQL text of audited statements (needed by S04/S05 evidence).
--    audit_trail is a static parameter -> requires a restart of the instance.
--    Run once from CDB$ROOT, then restart:
--      ALTER SYSTEM SET audit_trail=DB,EXTENDED SCOPE=SPFILE;
--      SHUTDOWN IMMEDIATE;  STARTUP;

-- 1) Sessions (S01 failed logons, S02 off-hours logons)
AUDIT SESSION;

-- 2) Data access on the HC schema (S03, S04): by access, successful AND failed
AUDIT SELECT TABLE BY ACCESS;
AUDIT UPDATE TABLE BY ACCESS;
AUDIT DELETE TABLE BY ACCESS;

-- 3) Object-level auditing on the most sensitive tables (precise object evidence)
AUDIT SELECT, UPDATE, DELETE ON hc.dossiers_medicaux BY ACCESS;
AUDIT SELECT, UPDATE, DELETE ON hc.patients          BY ACCESS;

-- 4) Privileged operations (S05)
AUDIT USER;
AUDIT ROLE;
AUDIT SYSTEM GRANT;
AUDIT GRANT ANY OBJECT PRIVILEGE;
AUDIT ALTER SYSTEM;
AUDIT ALTER DATABASE;
AUDIT PROFILE;

-- 5) Final check
@SQL/02_audit_verify.sql
