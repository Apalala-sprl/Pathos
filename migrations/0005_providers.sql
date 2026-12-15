-- Vulnerability providers (spec 018). Descriptors added by the platform administrators
-- (the provided ones live in the binary), each organisation's choice of sources (row-level
-- security), and the shared cache of public advisories.

CREATE TABLE vuln_providers (
    id TEXT COLLATE "C" PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9-]{1,39}$'),
    descriptor TEXT COLLATE "C" NOT NULL,
    added_at TEXT COLLATE "C" NOT NULL,
    added_by TEXT COLLATE "C" NOT NULL
);

CREATE TABLE org_providers (
    org_id BIGINT NOT NULL DEFAULT nullif(current_setting('pathos.org', true), '')::bigint
        REFERENCES organisations(id) ON DELETE CASCADE,
    provider TEXT COLLATE "C" NOT NULL,
    enabled BIGINT NOT NULL,
    mirror TEXT COLLATE "C",
    PRIMARY KEY (org_id, provider)
);
ALTER TABLE org_providers ENABLE ROW LEVEL SECURITY;
ALTER TABLE org_providers FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON org_providers
    USING (org_id = nullif(current_setting('pathos.org', true), '')::bigint)
    WITH CHECK (org_id = nullif(current_setting('pathos.org', true), '')::bigint);

CREATE TABLE advisories_cache (
    provider TEXT COLLATE "C" NOT NULL,
    id TEXT COLLATE "C" NOT NULL,
    body TEXT COLLATE "C" NOT NULL,
    fetched_at TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (provider, id)
);
