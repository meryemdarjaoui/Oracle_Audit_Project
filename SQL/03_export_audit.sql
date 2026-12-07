-- 03_export_audit.sql : export audit records to CSV for Python (same 11-column contract as week 1)
-- Usage (from project root):  sqlplus / as sysdba @SQL/03_export_audit.sql 7
--   &1 = number of days to export (default 7)
SET ECHO OFF FEEDBACK OFF HEADING ON PAGESIZE 0 LINESIZE 32767 TRIMSPOOL ON VERIFY OFF
SET MARKUP CSV ON QUOTE ON
ALTER SESSION SET CONTAINER=ORCLPDB;
DEFINE days = "&1"
SPOOL exports/audit_export.csv
SELECT TO_CHAR(timestamp,'YYYY-MM-DD HH24:MI:SS') AS event_timestamp,
       username        AS dbusername,
       action_name,
       owner           AS object_schema,
       obj_name        AS object_name,
       CAST(sql_text AS VARCHAR2(2000)) AS sql_text,
       returncode      AS return_code,
       userhost,
       os_username,
       CAST(NULL AS VARCHAR2(1)) AS client_program_name,
       CAST(NULL AS VARCHAR2(30)) AS unified_audit_policies
FROM   dba_audit_trail
WHERE  timestamp >= SYSDATE - &days
AND    username <> 'TEST_AUDIT'
AND   (owner = 'HC'
       OR action_name IN ('LOGON','LOGOFF','CREATE USER','ALTER USER','DROP USER',
                          'SYSTEM GRANT','SYSTEM REVOKE','GRANT OBJECT','REVOKE OBJECT',
                          'CREATE ROLE','ALTER ROLE','DROP ROLE','ALTER SYSTEM'))
UNION ALL
-- Fine-Grained Auditing records (policy name goes in the unified_audit_policies column)
SELECT TO_CHAR(timestamp,'YYYY-MM-DD HH24:MI:SS'), db_user, statement_type,
       object_schema, object_name, CAST(sql_text AS VARCHAR2(2000)), 0,
       userhost, os_user, CAST(NULL AS VARCHAR2(1)), policy_name
FROM   dba_fga_audit_trail
WHERE  timestamp >= SYSDATE - &days
ORDER BY 1;
SPOOL OFF
SET MARKUP CSV OFF
EXIT
