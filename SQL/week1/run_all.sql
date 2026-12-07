-- =====================================================================
-- Runs the whole Week 1 setup in order. From the project root:
--     sqlplus /nolog
--     SQL> @SQL/week1/run_all.sql
-- (no SPOOL here on purpose: take screenshots instead, a log could contain connect strings)
-- =====================================================================
@SQL/week1/00_passwords.sql
@SQL/week1/create_users.sql
@SQL/week1/create_tables.sql
@SQL/week1/insert_data.sql
@SQL/week1/grants.sql
@SQL/week1/audit.sql
@SQL/week1/audit_tests.sql
