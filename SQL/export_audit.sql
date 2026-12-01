
SET ECHO OFF
SET FEEDBACK OFF
SET HEADING ON
SET PAGESIZE 0
SET LINESIZE 32767
SET TRIMSPOOL ON
SET MARKUP CSV ON QUOTE ON

SPOOL exports/audit_sample.csv

SELECT TO_CHAR(timestamp,'YYYY-MM-DD HH24:MI:SS') AS event_timestamp,
       username AS dbusername,
       action_name,
       owner AS object_schema,
       obj_name AS object_name,
       sql_text,
       returncode AS return_code,
       userhost,
       os_username,
       CAST(NULL AS VARCHAR2(1)) AS client_program_name,
       CAST(NULL AS VARCHAR2(1)) AS unified_audit_policies
FROM dba_audit_trail
WHERE (owner = 'HC' OR action_name IN ('LOGON','LOGOFF'))
AND username <> 'TEST_AUDIT'
ORDER BY timestamp;

SPOOL OFF
SET MARKUP CSV OFF
EXIT
