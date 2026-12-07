-- =====================================================================
-- 04_fga_policies.sql (Week 2) - Fine-Grained Auditing policies (DBMS_FGA)
-- Run as SYSDBA in ORCLPDB.  v$option 'Fine-grained Auditing' = TRUE in our env.
-- Why FGA: Unified Auditing is disabled here, FGA gives named, column-level policies
-- and stores the SQL text (audit_trail => DB + EXTENDED) without restarting the instance.
-- Records appear in DBA_FGA_AUDIT_TRAIL.
-- =====================================================================
SET ECHO ON FEEDBACK ON

-- Idempotent: drop if they already exist (ignore ORA-28102 when absent)
BEGIN DBMS_FGA.DROP_POLICY('HC','DOSSIERS_MEDICAUX','FGA_DOSSIERS_DIAG'); EXCEPTION WHEN OTHERS THEN NULL; END;
/
BEGIN DBMS_FGA.DROP_POLICY('HC','PATIENTS','FGA_PATIENTS_CIN');           EXCEPTION WHEN OTHERS THEN NULL; END;
/

-- Policy 1: any read/modification of the medical diagnosis / treatment (confidential records)
BEGIN
  DBMS_FGA.ADD_POLICY(
    object_schema   => 'HC',
    object_name     => 'DOSSIERS_MEDICAUX',
    policy_name     => 'FGA_DOSSIERS_DIAG',
    audit_condition => NULL,                       -- always audit
    audit_column    => 'DIAGNOSTIC,TRAITEMENT',
    statement_types => 'SELECT,UPDATE,DELETE',
    audit_trail     => DBMS_FGA.DB + DBMS_FGA.EXTENDED,   -- keep SQL text + bind values
    audit_column_opts => DBMS_FGA.ANY_COLUMNS,
    enable          => TRUE);
END;
/

-- Policy 2: access to the national identity number (CIN) of patients
BEGIN
  DBMS_FGA.ADD_POLICY(
    object_schema   => 'HC',
    object_name     => 'PATIENTS',
    policy_name     => 'FGA_PATIENTS_CIN',
    audit_condition => NULL,
    audit_column    => 'CIN',
    statement_types => 'SELECT,UPDATE',
    audit_trail     => DBMS_FGA.DB + DBMS_FGA.EXTENDED,
    audit_column_opts => DBMS_FGA.ANY_COLUMNS,
    enable          => TRUE);
END;
/

COL object_name FORMAT A20
COL policy_name FORMAT A22
COL policy_column FORMAT A25
SELECT object_name, policy_name, policy_column, enabled FROM dba_audit_policies WHERE object_schema='HC';
