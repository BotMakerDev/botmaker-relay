-- SPDX-FileCopyrightText: 2026 LiQiyeDev
-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

create schema if not exists pilot;

-- One row per registered PC. secret_hash is SHA-256 of the PC's secret; the secret itself is never stored.
create table if not exists pilot.pcs (
    pc_id       text primary key,
    secret_hash bytea       not null,
    created     timestamptz not null default now(),
    last_seen   timestamptz not null default now()
);

-- One row per phone that asked for a push. Goes with its PC.
create table if not exists pilot.push_targets (
    fcm_token text primary key,
    pc_id     text        not null references pilot.pcs (pc_id) on delete cascade,
    created   timestamptz not null default now(),
    last_seen timestamptz not null default now()
);

create index if not exists push_targets_pc_id on pilot.push_targets (pc_id);
create index if not exists pcs_last_seen on pilot.pcs (last_seen);
