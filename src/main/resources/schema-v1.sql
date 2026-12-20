-- SPDX-FileCopyrightText: 2026 LiQiyeDev
-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

-- The schema itself is made by PostgresStore only when it is missing: `create schema if not exists` needs CREATE on
-- the whole database even when the schema exists, and the relay's role holds CREATE on schema pilot only.

-- One row per registered PC. secret_hash is SHA-256 of the PC's secret; the secret itself is never stored.
create table if not exists pilot.pcs (
    pc_id       text primary key,
    secret_hash bytea       not null,
    created     timestamptz not null default now(),
    last_seen   timestamptz not null default now()
);

-- One row per (PC, phone token) that asked for a push. A phone paired to two PCs has a row for each. Goes with its PC.
create table if not exists pilot.push_targets (
    pc_id     text        not null references pilot.pcs (pc_id) on delete cascade,
    fcm_token text        not null,
    created   timestamptz not null default now(),
    last_seen timestamptz not null default now(),
    primary key (pc_id, fcm_token)
);

-- removePushTarget(token) deletes the token for every PC.
create index if not exists push_targets_fcm_token on pilot.push_targets (fcm_token);

create index if not exists pcs_last_seen on pilot.pcs (last_seen);
