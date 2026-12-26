-- v5.1: two-way Hub -> Agent polling state (pending_action, target/agent version tracking)
ALTER TABLE hub_agents ADD COLUMN agent_version TEXT;
ALTER TABLE hub_agents ADD COLUMN pending_action TEXT;
ALTER TABLE hub_agents ADD COLUMN pending_action_at TEXT;
