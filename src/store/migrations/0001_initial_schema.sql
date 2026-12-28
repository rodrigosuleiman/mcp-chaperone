-- The audit trail. Rows are only ever inserted, each one chained to the one
-- before it by `prev_hash` and `hash`.
CREATE TABLE audit_events (
  seq               BIGSERIAL PRIMARY KEY,
  id                UUID        NOT NULL UNIQUE,
  ts                TIMESTAMPTZ NOT NULL,
  event_type        TEXT        NOT NULL,
  gateway_instance  UUID,
  actor             TEXT,
  os_user           TEXT,
  client_name       TEXT,
  client_version    TEXT,
  protocol_version  TEXT,
  upstream          TEXT,
  call_id           UUID,
  request_id        TEXT,
  tool              TEXT,
  args_redacted     JSONB,
  args_truncated    BOOLEAN,
  args_fingerprint  TEXT,
  decision          TEXT,
  rule_id           TEXT,
  policy_hash       TEXT,
  approval_id       UUID,
  decided_by        TEXT,
  outcome           TEXT,
  duration_ms       INTEGER,
  result_bytes      INTEGER,
  trace_id          TEXT,
  detail            JSONB,
  prev_hash         TEXT,
  hash              TEXT        NOT NULL
);
CREATE INDEX audit_events_ts ON audit_events (ts);
CREATE INDEX audit_events_call ON audit_events (call_id);
CREATE INDEX audit_events_actor ON audit_events (actor, ts);
CREATE INDEX audit_events_tool ON audit_events (tool, ts);
CREATE INDEX audit_events_approval ON audit_events (approval_id);

-- Tool calls waiting for, or settled by, a human decision.
CREATE TABLE approvals (
  id                   UUID PRIMARY KEY,
  created_at           TIMESTAMPTZ NOT NULL,
  expires_at           TIMESTAMPTZ NOT NULL,
  status               TEXT NOT NULL
    CHECK (status IN ('pending','approved','denied','expired','cancelled','consumed')),
  actor                TEXT NOT NULL,
  upstream             TEXT NOT NULL,
  tool                 TEXT NOT NULL,
  fingerprint          TEXT NOT NULL,
  args_redacted        JSONB NOT NULL,
  args_truncated       BOOLEAN NOT NULL DEFAULT false,
  rule_id              TEXT NOT NULL,
  policy_hash          TEXT NOT NULL,
  reason               TEXT,
  allowed_approvers    TEXT[],
  decided_by           TEXT,
  decided_at           TIMESTAMPTZ,
  decision_note        TEXT,
  grant_expires_at     TIMESTAMPTZ,
  consumed_at          TIMESTAMPTZ,
  consumed_by_instance UUID
);
CREATE INDEX approvals_lookup ON approvals (fingerprint, actor, status);
CREATE INDEX approvals_status ON approvals (status, expires_at);

-- Who may decide approvals. Only a hash of each token is kept.
CREATE TABLE approvers (
  id          UUID PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9-]{1,64}$'),
  token_hash  TEXT NOT NULL UNIQUE,
  created_at  TIMESTAMPTZ NOT NULL,
  disabled_at TIMESTAMPTZ
);
