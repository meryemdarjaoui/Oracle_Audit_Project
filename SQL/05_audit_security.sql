-- =====================================================================
-- 05_audit_security.sql (Week 2) - Protect the audit evidence + least privilege
-- Run as SYSDBA in ORCLPDB.  Passwords are PROMPTED (never stored in the repo).
-- =====================================================================
SET ECHO ON FEEDBACK ON VERIFY OFF
ACCEPT reader_pwd CHAR PROMPT 'Password for AUDIT_READER: ' HIDE

-- 1) Read-only account used by the Python export (NOT SYSDBA): least privilege
CREATE USER audit_reader IDENTIFIED BY "&reader_pwd" PROFILE DEFAULT;
GRANT CREATE SESSION TO audit_reader;
GRANT SELECT ON sys.dba_audit_trail     TO audit_reader;
GRANT SELECT ON sys.dba_fga_audit_trail TO audit_reader;

-- 2) Detect tampering of the audit trail.
-- Object audit on SYS.AUD$ / SYS.FGA_LOG$ is refused inside a PDB (ORA-65040),
-- so we audit the powerful ANY-table privileges that could be used to alter them.
AUDIT INSERT ANY TABLE;
AUDIT UPDATE ANY TABLE;
AUDIT DELETE ANY TABLE;
-- Remaining limit: SYSDBA actions are only recorded if audit_sys_operations=TRUE (OS file).
SHOW PARAMETER audit_sys_operations

-- 3) Audit the use of audit-management privileges
AUDIT AUDIT SYSTEM;
AUDIT DROP ANY TABLE;
AUDIT ALTER ANY TABLE;

-- 4) Verification (evidence for the report)
SELECT username, account_status FROM dba_users WHERE username='AUDIT_READER';
SELECT privilege, success, failure FROM dba_priv_audit_opts
 WHERE privilege IN ('INSERT ANY TABLE','UPDATE ANY TABLE','DELETE ANY TABLE','DROP ANY TABLE','ALTER ANY TABLE','AUDIT SYSTEM');
