-- =====================================================================
-- (passwords are prompted by 00_passwords.sql - none is stored in the repository)
-- Week 1 - Privilèges (principe du moindre privilège)
-- À exécuter en SYSDBA, après create_tables.sql (les tables doivent exister)
-- =====================================================================
SET ECHO ON
SET DEFINE ON
SET VERIFY OFF

CONNECT / AS SYSDBA
ALTER SESSION SET CONTAINER=ORCLPDB;

-- Connexion
GRANT CREATE SESSION TO DR_ALAMI;
GRANT CREATE SESSION TO INF_BENALI;
GRANT CREATE SESSION TO RH_ADMIN;

-- DR_ALAMI (médecin) : lecture/modification patients + dossiers, lecture du reste
GRANT SELECT, UPDATE ON HC.PATIENTS          TO DR_ALAMI;
GRANT SELECT, UPDATE ON HC.DOSSIERS_MEDICAUX TO DR_ALAMI;
GRANT SELECT         ON HC.MEDECINS          TO DR_ALAMI;
GRANT SELECT         ON HC.CONSULTATIONS     TO DR_ALAMI;

-- INF_BENALI (infirmier) : pas d'accès aux dossiers médicaux
GRANT SELECT ON HC.PATIENTS      TO INF_BENALI;
GRANT SELECT ON HC.CONSULTATIONS TO INF_BENALI;

-- RH_ADMIN : uniquement la liste des médecins
GRANT SELECT ON HC.MEDECINS TO RH_ADMIN;
