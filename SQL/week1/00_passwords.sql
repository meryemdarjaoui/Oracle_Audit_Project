-- =====================================================================
-- Week 1 - asks (hidden) for the passwords used by the other week1 scripts.
-- Run it first, in the SAME sqlplus session:  @SQL/week1/00_passwords.sql
-- Choose NEW passwords (never the ones that were once pushed to GitHub).
-- =====================================================================
SET ECHO OFF
ACCEPT hc_pwd   CHAR PROMPT 'Password HC         : ' HIDE
ACCEPT dr_pwd   CHAR PROMPT 'Password DR_ALAMI   : ' HIDE
ACCEPT inf_pwd  CHAR PROMPT 'Password INF_BENALI : ' HIDE
ACCEPT rh_pwd   CHAR PROMPT 'Password RH_ADMIN   : ' HIDE
ACCEPT test_pwd CHAR PROMPT 'Password TEST_AUDIT : ' HIDE
