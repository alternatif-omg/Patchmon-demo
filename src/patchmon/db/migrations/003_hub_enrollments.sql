-- ============================================================
-- Multi-Server Hub Mode: Single-Use Enrollment Tokens (Auto-Detect Agent Hostname)
-- ============================================================
CREATE TABLE IF NOT EXISTS hub_enrollments (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash      TEXT NOT NULL UNIQUE,
    display_name    TEXT NOT NULL DEFAULT '',
    environment     TEXT NOT NULL DEFAULT 'production',
    used_agent_id   TEXT,
    used_at         TEXT,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_hub_enrollments_unused ON hub_enrollments(token_hash) WHERE used_at IS NULL;
