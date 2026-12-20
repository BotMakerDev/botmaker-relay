-- SPDX-FileCopyrightText: 2026 LiQiyeDev
-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

-- Applied by PostgresStore after schema-v1.sql, on every start: each statement is a no-op once it has run.
-- Accounts: no email, no person's name, no token and no private key is stored. Only the Firebase uid, a phone's
-- public key and name, a PC's name, and sealed blobs the relay cannot open.

-- One row per signed-in account (the Firebase uid). Deleted by the account, or after 2 years unseen.
create table if not exists pilot.accounts (
    uid       text primary key,
    created   timestamptz not null default now(),
    last_seen timestamptz not null default now()
);

-- A PC has at most one owner. rekey_due: the PC must re-key before the relay routes any phone to it.
-- owner_uid has no foreign key: the relay clears it in the same transaction that deletes the account.
alter table pilot.pcs add column if not exists owner_uid text;
alter table pilot.pcs add column if not exists name text;
alter table pilot.pcs add column if not exists rekey_due boolean not null default false;
-- Bumped each time rekey_due is set: a re-key clears the mark only if no removal marked it again meanwhile.
alter table pilot.pcs add column if not exists rekey_gen bigint not null default 0;

create index if not exists pcs_owner_uid on pilot.pcs (owner_uid) where owner_uid is not null;

-- One row per signed-in phone: its public key only. Goes with its account.
create table if not exists pilot.devices (
    device_id  text primary key,
    uid        text        not null references pilot.accounts (uid) on delete cascade,
    public_key bytea       not null,
    name       text        not null,
    created    timestamptz not null default now(),
    last_seen  timestamptz not null default now()
);

create index if not exists devices_uid on pilot.devices (uid);

-- Which devices hold a PC's pairing. Goes with the device or the PC.
create table if not exists pilot.device_approvals (
    pc_id       text        not null references pilot.pcs (pc_id) on delete cascade,
    device_id   text        not null references pilot.devices (device_id) on delete cascade,
    approved_at timestamptz not null default now(),
    primary key (pc_id, device_id)
);

create index if not exists device_approvals_device on pilot.device_approvals (device_id);

-- A phone asking to join a PC. Dropped after 10 minutes, when answered (approved or refused), or with the device or the PC.
create table if not exists pilot.join_requests (
    id           text primary key,
    pc_id        text        not null references pilot.pcs (pc_id) on delete cascade,
    device_id    text        not null references pilot.devices (device_id) on delete cascade,
    created      timestamptz not null default now()
);

create index if not exists join_requests_pc on pilot.join_requests (pc_id);
create index if not exists join_requests_device on pilot.join_requests (device_id);
create index if not exists join_requests_created on pilot.join_requests (created);

-- A pairing sealed to one device's public key, waiting for it. Deleted when fetched, or after 30 days.
create table if not exists pilot.sealed_pairings (
    pc_id     text        not null references pilot.pcs (pc_id) on delete cascade,
    device_id text        not null references pilot.devices (device_id) on delete cascade,
    blob      bytea       not null,
    created   timestamptz not null default now(),
    primary key (pc_id, device_id)
);

create index if not exists sealed_pairings_device on pilot.sealed_pairings (device_id);
create index if not exists sealed_pairings_created on pilot.sealed_pairings (created);

create index if not exists accounts_last_seen on pilot.accounts (last_seen);
