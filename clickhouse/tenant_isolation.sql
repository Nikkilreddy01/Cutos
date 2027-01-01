-- Cutos — ClickHouse Multi-Tenant Row Policy & Quota Template
-- Apply per tenant when running shared ClickHouse clusters.
-- Replace `<tenant_id>` and `<database>` before execution.

CREATE ROLE IF NOT EXISTS cutos_tenant_reader;

CREATE SETTINGS PROFILE IF NOT EXISTS cutos_analyst_profile SETTINGS
    max_execution_time = 30,
    max_memory_usage = 2147483648,
    max_result_rows = 10000,
    result_overflow_mode = 'break';

CREATE QUOTA IF NOT EXISTS cutos_tenant_quota
FOR INTERVAL 1 hour
    MAX queries = 5000,
    MAX execution_time = 600,
    MAX result_rows = 5000000
TO cutos_tenant_reader;

-- Example tenant-scoped row policies (requires tenant_id column on target tables):
-- CREATE ROW POLICY IF NOT EXISTS security_events_tenant_policy
--     ON <database>.security_events
--     FOR SELECT
--     USING tenant_id = '<tenant_id>'
--     TO cutos_role_<tenant_id>;
--
-- CREATE ROW POLICY IF NOT EXISTS network_events_tenant_policy
--     ON <database>.network_events
--     FOR SELECT
--     USING tenant_id = '<tenant_id>'
--     TO cutos_role_<tenant_id>;
