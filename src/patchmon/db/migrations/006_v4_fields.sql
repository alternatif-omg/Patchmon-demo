-- v4 fields: separate inactive kernels on host snapshots and preserve vendor priority per finding
ALTER TABLE host_snapshots ADD COLUMN inactive_kernels_json TEXT;
ALTER TABLE findings ADD COLUMN vendor_priority TEXT;
