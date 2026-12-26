-- ============================================================
-- Multi-Server Hub Mode: Registered Agents & Snapshot Store
-- ============================================================
CREATE TABLE IF NOT EXISTS hub_agents (
    agent_id            TEXT PRIMARY KEY,
    display_name        TEXT NOT NULL,
    token_hash          TEXT NOT NULL,
    environment         TEXT NOT NULL DEFAULT 'production',
    is_active           INTEGER NOT NULL DEFAULT 1,
    last_seen_at        TEXT,
    last_ip             TEXT,
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS hub_snapshots (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id            TEXT NOT NULL REFERENCES hub_agents(agent_id) ON DELETE CASCADE,
    received_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    scan_started_at     TEXT NOT NULL,
    hostname            TEXT NOT NULL,
    os_name             TEXT NOT NULL,
    os_version          TEXT NOT NULL,
    arch                TEXT NOT NULL,
    kernel_running      TEXT NOT NULL,
    reboot_required     INTEGER NOT NULL DEFAULT 0,
    reboot_days_pending INTEGER NOT NULL DEFAULT 0,
    total_packages      INTEGER NOT NULL DEFAULT 0,
    upgradable_packages INTEGER NOT NULL DEFAULT 0,
    cnt_critical        INTEGER NOT NULL DEFAULT 0,
    cnt_high            INTEGER NOT NULL DEFAULT 0,
    cnt_medium          INTEGER NOT NULL DEFAULT 0,
    cnt_low             INTEGER NOT NULL DEFAULT 0,
    cnt_unpatched       INTEGER NOT NULL DEFAULT 0,
    cnt_kev             INTEGER NOT NULL DEFAULT 0,
    cnt_eol             INTEGER NOT NULL DEFAULT 0,
    snapshot_json       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hub_snapshots_agent ON hub_snapshots(agent_id, id DESC);

CREATE TABLE IF NOT EXISTS hub_latest_findings (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id            TEXT NOT NULL REFERENCES hub_agents(agent_id) ON DELETE CASCADE,
    snapshot_id         INTEGER NOT NULL REFERENCES hub_snapshots(id) ON DELETE CASCADE,
    vuln_id             TEXT NOT NULL,
    package_name        TEXT NOT NULL,
    ecosystem           TEXT NOT NULL,
    installed_version   TEXT NOT NULL,
    fixed_version       TEXT,
    patch_status        TEXT NOT NULL,
    severity            TEXT NOT NULL,
    cvss_score          REAL,
    is_kev              INTEGER NOT NULL DEFAULT 0,
    vendor_url          TEXT,
    nvd_url             TEXT
);
CREATE INDEX IF NOT EXISTS idx_hub_findings_vuln ON hub_latest_findings(vuln_id);
CREATE INDEX IF NOT EXISTS idx_hub_findings_agent ON hub_latest_findings(agent_id, severity);
