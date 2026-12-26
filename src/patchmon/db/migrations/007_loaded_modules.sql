-- v5: store active loaded kernel modules per host snapshot for driver CVE narrowing
ALTER TABLE host_snapshots ADD COLUMN loaded_modules_json TEXT;
