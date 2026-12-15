-- SonarQube project of a GitLab or Gitea repository, chosen by hand (spec 022).
CREATE TABLE quality_gate_keys (
    org_id BIGINT NOT NULL DEFAULT nullif(current_setting('pathos.org', true), '')::bigint
        REFERENCES organisations(id) ON DELETE CASCADE,
    project_key TEXT COLLATE "C" NOT NULL,
    sonar_key TEXT COLLATE "C" NOT NULL,
    set_at TEXT COLLATE "C" NOT NULL,
    set_by TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (org_id, project_key)
);

ALTER TABLE quality_gate_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE quality_gate_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON quality_gate_keys
    USING (org_id = nullif(current_setting('pathos.org', true), '')::bigint)
    WITH CHECK (org_id = nullif(current_setting('pathos.org', true), '')::bigint);
