-- =====================================================================
-- 06_retention.sql (Week 2) - Audit retention: purge ONLY after export + hash (see run_pipeline.py)
-- Policy: keep 90 days online in the DB; older records are exported (CSV + SHA-256) then purged.
-- Usage:  @SQL/06_retention.sql 90
-- =====================================================================
SET SERVEROUTPUT ON VERIFY OFF
DEFINE keep_days = "&1"
BEGIN
  IF NOT DBMS_AUDIT_MGMT.IS_CLEANUP_INITIALIZED(DBMS_AUDIT_MGMT.AUDIT_TRAIL_DB_STD) THEN
    DBMS_AUDIT_MGMT.INIT_CLEANUP(
      audit_trail_type         => DBMS_AUDIT_MGMT.AUDIT_TRAIL_DB_STD,   -- AUD$ and FGA_LOG$
      default_cleanup_interval => 24);
  END IF;
  DBMS_AUDIT_MGMT.SET_LAST_ARCHIVE_TIMESTAMP(
    audit_trail_type  => DBMS_AUDIT_MGMT.AUDIT_TRAIL_DB_STD,
    last_archive_time => SYSTIMESTAMP - INTERVAL '&keep_days' DAY);
  DBMS_AUDIT_MGMT.CLEAN_AUDIT_TRAIL(
    audit_trail_type        => DBMS_AUDIT_MGMT.AUDIT_TRAIL_DB_STD,
    use_last_arch_timestamp => TRUE);
  DBMS_OUTPUT.PUT_LINE('Audit records older than &keep_days days purged.');
END;
/
