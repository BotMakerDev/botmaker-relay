-- SPDX-FileCopyrightText: 2026 LiQiyeDev
-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

-- Applied by PostgresStore after schema-v2.sql, on every start: each statement is a no-op once it has run.
-- Commit then reveal on a join request: the relay keeps the phone's commit and who opened the request, never the
-- phone's salt or the opener's nonce (it only forwards them).

-- A request from before this change has no commit and cannot be answered any more: it goes (the phone asks again).
alter table pilot.join_requests add column if not exists commitment bytea;
delete from pilot.join_requests where commitment is null;
alter table pilot.join_requests alter column commitment set not null;
-- Null until an approver opens the request: 'pc' for the PC itself, else the approving device's id.
alter table pilot.join_requests add column if not exists opener text;
-- True once the joiner sent its salt to the opener (through the relay); approving needs it.
alter table pilot.join_requests add column if not exists revealed boolean not null default false;
