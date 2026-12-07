-- =====================================================================
-- (passwords are prompted by 00_passwords.sql - none is stored in the repository)
-- Week 1 - Création des utilisateurs (ORCLPDB)
-- À exécuter en SYSDBA. Script relançable : ignore ORA-01920 (user existe déjà)
-- =====================================================================
SET ECHO ON
SET DEFINE ON
SET VERIFY OFF
SET SERVEROUTPUT ON

CONNECT / AS SYSDBA
ALTER SESSION SET CONTAINER=ORCLPDB;
SHOW CON_NAME;

DECLARE
  PROCEDURE make_user(p_name VARCHAR2, p_pwd VARCHAR2) IS
  BEGIN
    EXECUTE IMMEDIATE 'CREATE USER ' || p_name || ' IDENTIFIED BY "' || p_pwd || '"';
    DBMS_OUTPUT.PUT_LINE(p_name || ' cree.');
  EXCEPTION
    WHEN OTHERS THEN
      IF SQLCODE = -1920 THEN
        DBMS_OUTPUT.PUT_LINE(p_name || ' existe deja (ORA-01920) - ignore.');
      ELSE
        RAISE;
      END IF;
  END;
BEGIN
  make_user('HC', '&hc_pwd');    -- propriétaire du schéma
  make_user('DR_ALAMI', '&dr_pwd');    -- médecin
  make_user('INF_BENALI', '&inf_pwd');   -- infirmier
  make_user('RH_ADMIN', '&rh_pwd');    -- administration RH
  make_user('TEST_AUDIT', '&test_pwd');  -- utilisateur de test pour l'audit
END;
/

-- Quotas sur le tablespace USERS (sinon ORA-01950 à l'INSERT)
ALTER USER HC         QUOTA UNLIMITED ON USERS;
ALTER USER DR_ALAMI   QUOTA UNLIMITED ON USERS;
ALTER USER INF_BENALI QUOTA UNLIMITED ON USERS;
ALTER USER RH_ADMIN   QUOTA UNLIMITED ON USERS;
ALTER USER TEST_AUDIT QUOTA UNLIMITED ON USERS;

-- Privilèges système du propriétaire HC et de TEST_AUDIT
GRANT CONNECT, RESOURCE TO HC;
GRANT CREATE TABLE, CREATE VIEW, CREATE PROCEDURE, CREATE SEQUENCE TO HC;
GRANT CONNECT, RESOURCE TO TEST_AUDIT;

-- Vérification
SELECT username, account_status
FROM   dba_users
WHERE  username IN ('HC','DR_ALAMI','INF_BENALI','RH_ADMIN','TEST_AUDIT');
