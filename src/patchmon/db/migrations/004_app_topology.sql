-- ============================================================
-- Per-App / Domain Grouping & Infrastructure Topology
-- ============================================================
ALTER TABLE packages ADD COLUMN app_name TEXT NOT NULL DEFAULT '';
ALTER TABLE packages ADD COLUMN component_role TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_packages_scan_app ON packages(scan_id, app_name);

CREATE TABLE IF NOT EXISTS scan_topologies (
    scan_id         INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    topology_json   TEXT NOT NULL
);

ALTER TABLE hub_latest_findings ADD COLUMN app_name TEXT NOT NULL DEFAULT '';
ALTER TABLE hub_latest_findings ADD COLUMN component_role TEXT NOT NULL DEFAULT '';
ALTER TABLE hub_latest_findings ADD COLUMN category TEXT NOT NULL DEFAULT '';
