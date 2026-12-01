-- =====================================================================
-- Exécute tout Week 1 dans l'ordre et garde une trace dans docs/logs/
-- Lancer depuis le dossier sql/ :
--     cd sql
--     sqlplus /nolog
--     SQL> @run_all.sql
-- =====================================================================
SET ECHO ON
SET DEFINE OFF
SPOOL ../docs/logs/week1_run.log

@create_users.sql
@create_tables.sql
@insert_data.sql
@grants.sql
@audit.sql
@audit_tests.sql

SPOOL OFF
