-- 02_audit_verify.sql : proves which audit options are active (evidence for the report)
SET LINESIZE 200 PAGESIZE 100
COL audit_option FORMAT A32
COL user_name    FORMAT A15
COL object_name  FORMAT A22

PROMPT === Parameters ===
SHOW PARAMETER audit_trail
SELECT parameter, value FROM v$option WHERE parameter = 'Unified Auditing';

PROMPT === Statement audit options ===
SELECT audit_option, success, failure FROM dba_stmt_audit_opts
 WHERE user_name IS NULL ORDER BY audit_option;

PROMPT === Privilege audit options ===
SELECT privilege, success, failure FROM dba_priv_audit_opts ORDER BY privilege;

PROMPT === Object audit options on HC ===
SELECT owner, object_name, sel, upd, del FROM dba_obj_audit_opts WHERE owner='HC';

PROMPT === Audit trail volume by action (last 24h) ===
SELECT action_name, COUNT(*) nb FROM dba_audit_trail
 WHERE timestamp > SYSDATE-1 GROUP BY action_name ORDER BY nb DESC;
