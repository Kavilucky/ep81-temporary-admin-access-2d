-- Временный допуск и серверные сессии. Значения токенов никогда не хранятся.
CREATE TABLE IF NOT EXISTS grants (
    grant_id uuid PRIMARY KEY,
    subject text NOT NULL,
    starts_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > starts_at),
    state text NOT NULL CHECK (state IN ('pending','active','revoking','revoked')),
    edge_status text NOT NULL DEFAULT 'pending',
    revoked_at timestamptz
);
-- Для одного выделенного Access-приложения один незавершенный допуск.
CREATE UNIQUE INDEX IF NOT EXISTS one_outstanding_grant ON grants ((1))
    WHERE state IN ('pending','active','revoking');
CREATE TABLE IF NOT EXISTS sessions (
    token_hash text PRIMARY KEY,
    grant_id uuid NOT NULL REFERENCES grants(grant_id),
    subject text NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked boolean NOT NULL DEFAULT false
);
CREATE TABLE IF NOT EXISTS audit_log (
    id bigserial PRIMARY KEY, grant_id uuid REFERENCES grants(grant_id),
    event text NOT NULL, detail jsonb NOT NULL DEFAULT '{}',
    recorded_at timestamptz NOT NULL DEFAULT now()
);
-- Демонстрация инвентаризации сайта: метаданные, не значения ключей.
CREATE TABLE IF NOT EXISTS expected_inventory (
    kind text NOT NULL, identifier text NOT NULL, rights text NOT NULL,
    PRIMARY KEY(kind,identifier)
);
CREATE TABLE IF NOT EXISTS demo_inventory (
    kind text NOT NULL, identifier text NOT NULL, rights text NOT NULL,
    PRIMARY KEY(kind,identifier)
);
CREATE TABLE IF NOT EXISTS live_inventory (
    kind text NOT NULL, identifier text NOT NULL, rights text NOT NULL,
    PRIMARY KEY(kind,identifier)
);
CREATE TABLE IF NOT EXISTS inventory_meta (
    id integer PRIMARY KEY CHECK(id=1), baseline_ready boolean NOT NULL DEFAULT false,
    observed_at timestamptz, source_ok boolean NOT NULL DEFAULT false,
    last_alert_fingerprint text
);
INSERT INTO inventory_meta(id) VALUES (1) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS notify_outbox (
    id bigserial PRIMARY KEY, event_key text UNIQUE NOT NULL,
    message text NOT NULL, sent_at timestamptz
);
INSERT INTO expected_inventory(kind,identifier,rights)
VALUES ('user','owner-example','owner'),('token','integration-example','read')
ON CONFLICT DO NOTHING;
INSERT INTO demo_inventory(kind,identifier,rights)
SELECT kind,identifier,rights FROM expected_inventory ON CONFLICT DO NOTHING;
