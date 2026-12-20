-- Run with psql as the database administrator in botmaker. Repeat after upgrading the QR-only relay.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL lock_timeout = '3s';
SELECT 'CREATE ROLE pilot_dashboard LOGIN CONNECTION LIMIT 5'
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pilot_dashboard') \gexec
ALTER ROLE pilot_dashboard SET default_transaction_read_only = on;
ALTER ROLE pilot_dashboard SET statement_timeout = '10s';
GRANT CONNECT ON DATABASE botmaker TO pilot_dashboard;
CREATE SCHEMA IF NOT EXISTS pilot_reports;
REVOKE ALL ON SCHEMA pilot_reports FROM PUBLIC;
GRANT USAGE ON SCHEMA pilot_reports TO pilot_dashboard;

SELECT to_regclass('pilot.accounts') IS NOT NULL AS ready \gset
\if :ready
CREATE OR REPLACE VIEW pilot_reports.accounts AS
SELECT uid, created, last_seen FROM pilot.accounts;
CREATE OR REPLACE VIEW pilot_reports.pcs AS
SELECT pc_id, owner_uid, name, created, last_seen, rekey_due FROM pilot.pcs;
CREATE OR REPLACE VIEW pilot_reports.devices AS
SELECT device_id, uid, name, created, last_seen FROM pilot.devices;
CREATE OR REPLACE VIEW pilot_reports.approvals AS
SELECT pc_id, device_id, approved_at FROM pilot.device_approvals;
\else
CREATE OR REPLACE VIEW pilot_reports.accounts AS
SELECT NULL::text uid, NULL::timestamptz created, NULL::timestamptz last_seen WHERE false;
CREATE OR REPLACE VIEW pilot_reports.pcs AS
SELECT pc_id, NULL::text owner_uid, NULL::text name, created, last_seen, false rekey_due FROM pilot.pcs;
CREATE OR REPLACE VIEW pilot_reports.devices AS
SELECT NULL::text device_id, NULL::text uid, NULL::text name,
       NULL::timestamptz created, NULL::timestamptz last_seen WHERE false;
CREATE OR REPLACE VIEW pilot_reports.approvals AS
SELECT NULL::text pc_id, NULL::text device_id, NULL::timestamptz approved_at WHERE false;
\endif
CREATE OR REPLACE VIEW pilot_reports.status AS SELECT :'ready'::boolean AS account_schema;
GRANT SELECT ON pilot_reports.status, pilot_reports.accounts, pilot_reports.pcs,
    pilot_reports.devices, pilot_reports.approvals TO pilot_dashboard;
COMMIT;
