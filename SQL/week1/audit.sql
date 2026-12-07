-- =====================================================================
-- (passwords are prompted by 00_passwords.sql - none is stored in the repository)
-- Week 1 - Configuration de l'audit (Oracle 19c, audit traditionnel)
-- À exécuter en SYSDBA dans ORCLPDB
-- =====================================================================
SET ECHO ON
SET DEFINE ON
SET VERIFY OFF

CONNECT / AS SYSDBA
ALTER SESSION SET CONTAINER=ORCLPDB;

-- 1) Vérifier le mode d'audit
SELECT banner_full FROM v$version;
SHOW CON_NAME;
SELECT parameter, value FROM v$option WHERE parameter LIKE '%Audit%';
-- Résultat Week 1 : Unified Auditing = FALSE -> audit traditionnel (DBA_AUDIT_TRAIL)
SHOW PARAMETER audit;
-- Résultat Week 1 : audit_trail = DB, EXTENDED (EXTENDED remplit la colonne sql_text)

-- 2) Audit étendu : enregistre le texte SQL (sql_text) dans DBA_AUDIT_TRAIL
--    Paramètre statique -> redémarrage de la base nécessaire.
--    À lancer depuis la racine (CDB$ROOT), pas depuis ORCLPDB.
-- CONNECT / AS SYSDBA
-- ALTER SYSTEM SET audit_trail=DB,EXTENDED SCOPE=SPFILE;
-- SHUTDOWN IMMEDIATE
-- STARTUP

-- 3) Activer l'audit des accès aux tables et des sessions
AUDIT SELECT TABLE BY ACCESS;
AUDIT UPDATE TABLE BY ACCESS;
AUDIT DELETE TABLE BY ACCESS;
AUDIT SESSION;

-- 4) Vérifier les options d'audit actives
SELECT * FROM DBA_STMT_AUDIT_OPTS;
SELECT * FROM DBA_PRIV_AUDIT_OPTS;
SELECT * FROM DBA_OBJ_AUDIT_OPTS WHERE OWNER = 'HC';

-- Note : en mode traditionnel, unified_audit_trail reste vide
-- SELECT unified_audit_policies, COUNT(*) FROM unified_audit_trail
-- WHERE dbusername = 'TEST_AUDIT' GROUP BY unified_audit_policies;  -- aucune ligne
