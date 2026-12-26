-- ============================================================
-- 1. Migrasi, Autentikasi & Pengaturan
-- ============================================================
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    applied_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT 'admin',
    is_active       INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    last_login_at   TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash      TEXT PRIMARY KEY,
    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token      TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    client_ip       TEXT
);

CREATE TABLE IF NOT EXISTS settings (
    key             TEXT PRIMARY KEY,
    value_json      TEXT NOT NULL,
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- ============================================================
-- 2. Scan Run & Host Snapshot
-- ============================================================
CREATE TABLE IF NOT EXISTS scans (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    trigger_type            TEXT NOT NULL,
    status                  TEXT NOT NULL,
    started_at              TEXT NOT NULL,
    finished_at             TEXT,
    duration_ms             INTEGER,
    error_message           TEXT,

    total_packages          INTEGER NOT NULL DEFAULT 0,
    upgradable_packages     INTEGER NOT NULL DEFAULT 0,
    cnt_critical            INTEGER NOT NULL DEFAULT 0,
    cnt_high                INTEGER NOT NULL DEFAULT 0,
    cnt_medium              INTEGER NOT NULL DEFAULT 0,
    cnt_low                 INTEGER NOT NULL DEFAULT 0,
    cnt_unknown             INTEGER NOT NULL DEFAULT 0,
    cnt_unpatched           INTEGER NOT NULL DEFAULT 0,
    cnt_kev                 INTEGER NOT NULL DEFAULT 0,
    cnt_eol                 INTEGER NOT NULL DEFAULT 0,
    cnt_new_findings        INTEGER NOT NULL DEFAULT 0,
    reboot_required         INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);

CREATE TABLE IF NOT EXISTS host_snapshots (
    scan_id                 INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    hostname                TEXT NOT NULL,
    os_name                 TEXT NOT NULL,
    os_id                   TEXT NOT NULL,
    os_version              TEXT NOT NULL,
    os_codename             TEXT,
    arch                    TEXT NOT NULL,
    kernel_running          TEXT NOT NULL,
    kernel_latest_installed TEXT,
    kernel_reboot_pending   INTEGER NOT NULL DEFAULT 0,
    reboot_required         INTEGER NOT NULL DEFAULT 0,
    reboot_required_since   TEXT,
    reboot_days_pending     INTEGER NOT NULL DEFAULT 0,
    reboot_packages_json    TEXT,
    uptime_seconds          INTEGER
);

-- ============================================================
-- 3. Inventaris Paket, Runtime & Container
-- ============================================================
CREATE TABLE IF NOT EXISTS packages (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id             INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    category            TEXT NOT NULL,
    ecosystem           TEXT NOT NULL,
    name                TEXT NOT NULL,
    source_name         TEXT,
    installed_version   TEXT NOT NULL,
    candidate_version   TEXT,
    is_upgradable       INTEGER NOT NULL DEFAULT 0,
    is_security_update  INTEGER NOT NULL DEFAULT 0,
    location_path       TEXT NOT NULL DEFAULT '',
    extra_json          TEXT
);
CREATE INDEX IF NOT EXISTS idx_packages_scan_cat ON packages(scan_id, category);
CREATE INDEX IF NOT EXISTS idx_packages_scan_upg ON packages(scan_id, is_upgradable);
CREATE INDEX IF NOT EXISTS idx_packages_lookup ON packages(scan_id, ecosystem, name);

-- ============================================================
-- 4. Master CVE/Advisory & Temuan Per Scan
-- ============================================================
CREATE TABLE IF NOT EXISTS vulnerabilities (
    vuln_id             TEXT PRIMARY KEY,
    aliases_json        TEXT,
    summary             TEXT,
    description         TEXT,
    severity            TEXT NOT NULL,
    cvss_score          REAL,
    cvss_version        TEXT,
    cvss_vector         TEXT,
    cwe_ids_json        TEXT,
    is_kev              INTEGER NOT NULL DEFAULT 0,
    kev_date_added      TEXT,
    kev_due_date        TEXT,
    kev_required_action TEXT,
    epss_score          REAL,
    epss_percentile     REAL,
    published_at        TEXT,
    modified_at         TEXT,
    nvd_url             TEXT,
    cve_org_url         TEXT,
    osv_url             TEXT,
    references_json     TEXT,
    enriched_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id             INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    package_id          INTEGER NOT NULL REFERENCES packages(id) ON DELETE CASCADE,
    vuln_id             TEXT NOT NULL REFERENCES vulnerabilities(vuln_id),
    fingerprint         TEXT NOT NULL,

    patch_status        TEXT NOT NULL,
    fixed_version       TEXT,
    data_source         TEXT NOT NULL,
    vendor_advisory_id  TEXT,
    vendor_url          TEXT,
    vendor_status_raw   TEXT,
    vendor_status_note  TEXT,
    remediation_cmd     TEXT,

    first_seen_at       TEXT NOT NULL,
    is_new_in_scan      INTEGER NOT NULL DEFAULT 0,
    prev_patch_status   TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_scan_sev ON findings(scan_id, patch_status);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);
CREATE INDEX IF NOT EXISTS idx_findings_vuln ON findings(vuln_id);

CREATE TABLE IF NOT EXISTS finding_triages (
    fingerprint         TEXT PRIMARY KEY,
    status              TEXT NOT NULL DEFAULT 'open',
    note                TEXT,
    expires_at          TEXT,
    updated_by          INTEGER REFERENCES users(id),
    updated_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- ============================================================
-- 5. End-of-Life (EOL) Records
-- ============================================================
CREATE TABLE IF NOT EXISTS eol_records (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id             INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    product_type        TEXT NOT NULL,
    product_slug        TEXT NOT NULL,
    display_name        TEXT NOT NULL,
    installed_version   TEXT NOT NULL,
    cycle               TEXT NOT NULL,
    latest_in_cycle     TEXT,
    eol_date            TEXT,
    extended_eol_date   TEXT,
    is_eol              INTEGER NOT NULL DEFAULT 0,
    days_to_eol         INTEGER,
    eol_status          TEXT NOT NULL,
    reference_url       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eol_scan ON eol_records(scan_id);

-- ============================================================
-- 6. Sinkronisasi Feed, Antrean & Riwayat Alert
-- ============================================================
CREATE TABLE IF NOT EXISTS feed_sync_state (
    feed_name           TEXT PRIMARY KEY,
    source_url          TEXT NOT NULL,
    etag                TEXT,
    last_modified       TEXT,
    last_synced_at      TEXT,
    last_status         TEXT NOT NULL,
    records_count       INTEGER DEFAULT 0,
    error_message       TEXT
);

CREATE TABLE IF NOT EXISTS alert_history (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id             INTEGER REFERENCES scans(id) ON DELETE SET NULL,
    alert_type          TEXT NOT NULL,
    dedup_key           TEXT NOT NULL,
    channel             TEXT NOT NULL,
    severity            TEXT,
    subject             TEXT NOT NULL,
    payload_summary     TEXT,
    delivery_status     TEXT NOT NULL,
    error_message       TEXT,
    sent_at             TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_alert_dedup ON alert_history(dedup_key, sent_at DESC);
CREATE INDEX IF NOT EXISTS idx_alert_daily_cap ON alert_history(channel, delivery_status, sent_at DESC);

CREATE TABLE IF NOT EXISTS alert_queue (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id             INTEGER REFERENCES scans(id) ON DELETE CASCADE,
    alert_type          TEXT NOT NULL,
    dedup_key           TEXT NOT NULL UNIQUE,
    severity            TEXT NOT NULL,
    is_urgent_bypass    INTEGER NOT NULL DEFAULT 0,
    item_json           TEXT NOT NULL,
    deliver_after       TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending',
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_alert_queue_due ON alert_queue(status, deliver_after);
