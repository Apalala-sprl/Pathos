-- Schéma SQLite de Pathos 1.9.3 (SCHEMA de src/db.rs, puis ADDED_COLUMNS), fixture de migrate-sqlite.
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    started_at TEXT,
    finished_at TEXT,
    status TEXT CHECK (status IN ('running', 'success', 'failed')),
    error TEXT,
    findings_count INTEGER,
    cve_count INTEGER,
    credentials TEXT,
    region TEXT,
    scope TEXT,
    warning TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,
    cve TEXT,
    severity TEXT,
    status TEXT,
    title TEXT,
    description TEXT,
    exploit_available TEXT,
    fix_available TEXT,
    inspector_score REAL,
    epss_score REAL,
    repository_name TEXT,
    image_hash TEXT,
    image_tags TEXT,
    in_use_count INTEGER,
    last_in_use_at TEXT,
    resource_arn TEXT,
    finding_arn TEXT,
    -- JSON list of the Lambda functions (name[:alias]) running this image.
    lambda_functions TEXT,
    UNIQUE(scan_id, resource_arn, cve)
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id, status);
CREATE INDEX IF NOT EXISTS idx_findings_cve ON findings(cve);

CREATE TABLE IF NOT EXISTS finding_packages (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER REFERENCES findings(id) ON DELETE CASCADE,
    name TEXT,
    version TEXT,
    package_manager TEXT,
    file_path TEXT,
    fixed_in_version TEXT,
    source_layer_hash TEXT,
    remediation TEXT
);
CREATE INDEX IF NOT EXISTS idx_finding_packages_finding ON finding_packages(finding_id);
CREATE INDEX IF NOT EXISTS idx_finding_packages_file_path ON finding_packages(file_path);
CREATE INDEX IF NOT EXISTS idx_finding_packages_package_manager ON finding_packages(package_manager);
CREATE INDEX IF NOT EXISTS idx_finding_packages_name ON finding_packages(name);

CREATE TABLE IF NOT EXISTS triage (
    cve TEXT PRIMARY KEY,
    status TEXT CHECK (status IN ('to_mitigate', 'mitigated', 'false_positive', 'not_exploitable', 'accepted')),
    note TEXT,
    decided_at TEXT,
    changed_at TEXT,
    changed_by TEXT
);

CREATE TABLE IF NOT EXISTS triage_history (
    id INTEGER PRIMARY KEY,
    cve TEXT,
    old_status TEXT,
    new_status TEXT,
    note TEXT,
    changed_at TEXT,
    changed_by TEXT,
    -- Set when the decision is about one image repository only (occurrence_triage).
    repository_name TEXT
);
CREATE INDEX IF NOT EXISTS idx_triage_history_cve ON triage_history(cve);

-- CVSS / EPSS of a CVE from public sources (scores.rs): one row per source
-- looked up, with NULL scores when the source has none.
CREATE TABLE IF NOT EXISTS cve_scores (
    cve TEXT NOT NULL,
    source TEXT NOT NULL,
    cvss REAL,
    cvss_version TEXT,
    cvss_vector TEXT,
    epss REAL,
    fetched_at TEXT NOT NULL,
    PRIMARY KEY (cve, source)
);

-- Decision for one occurrence of a CVE: the images of one ECR repository.
-- Overrides the CVE-wide decision of `triage` for that repository; keyed on the
-- repository, not the digest or the ECS task, so it survives redeployments.
CREATE TABLE IF NOT EXISTS occurrence_triage (
    cve TEXT NOT NULL,
    repository_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('to_mitigate', 'mitigated', 'false_positive', 'not_exploitable', 'accepted')),
    note TEXT,
    changed_at TEXT NOT NULL,
    changed_by TEXT NOT NULL,
    PRIMARY KEY (cve, repository_name)
);

-- Secrets are sealed with the instance key (crypto.rs); never stored in clear.
CREATE TABLE IF NOT EXISTS fallback_credentials (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    access_key_hint TEXT NOT NULL,
    sealed TEXT NOT NULL,
    account_id TEXT,
    principal_arn TEXT,
    validated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sso_session (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    start_url TEXT NOT NULL,
    sealed TEXT NOT NULL,
    token_expires_at TEXT NOT NULL,
    client_expires_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    password_changed_at TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);

-- The SonarQube token is sealed with the instance key, like the AWS secrets.
CREATE TABLE IF NOT EXISTS sonar_connection (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    url TEXT NOT NULL,
    organization TEXT,
    sealed TEXT NOT NULL,
    server_version TEXT,
    validated_at TEXT NOT NULL
);

-- ECR repository <-> SonarQube project, set by hand (many-to-many).
CREATE TABLE IF NOT EXISTS sonar_links (
    id INTEGER PRIMARY KEY,
    repository_name TEXT NOT NULL,
    project_key TEXT NOT NULL,
    project_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL,
    UNIQUE(repository_name, project_key)
);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gitlab_connection (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    url TEXT NOT NULL,
    sealed TEXT NOT NULL,
    server_version TEXT,
    user_name TEXT,
    validated_at TEXT
);

CREATE TABLE IF NOT EXISTS gitea_connection (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    url TEXT NOT NULL,
    sealed TEXT NOT NULL,
    server_version TEXT,
    user_name TEXT,
    validated_at TEXT,
    insecure_tls INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS advisory_symbols (
    cve TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    fetched_at TEXT NOT NULL
);

-- Fixed versions published by OSV for a CVE (JSON list), cached a week.
CREATE TABLE IF NOT EXISTS fix_versions (
    cve TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    fetched_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS running_containers (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    image_hash TEXT NOT NULL,
    cluster TEXT NOT NULL,
    task_group TEXT,
    task TEXT NOT NULL,
    container TEXT NOT NULL,
    launch_type TEXT,
    started_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_running_containers_scan_image ON running_containers(scan_id, image_hash);

CREATE TABLE IF NOT EXISTS code_index_meta (
    project_key TEXT PRIMARY KEY,
    revision TEXT NOT NULL,
    files_listed INTEGER NOT NULL,
    files_skipped INTEGER NOT NULL,
    list_truncated INTEGER NOT NULL,
    indexed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS code_index (
    project_key TEXT NOT NULL,
    path TEXT NOT NULL,
    file_key TEXT NOT NULL,
    revision TEXT NOT NULL,
    facts TEXT NOT NULL,
    PRIMARY KEY (project_key, path)
);

CREATE TABLE IF NOT EXISTS code_files (
    project_key TEXT NOT NULL,
    path TEXT NOT NULL,
    file_key TEXT NOT NULL,
    PRIMARY KEY (project_key, path)
);

CREATE TABLE IF NOT EXISTS code_index_jobs (
    project_key TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    started_by TEXT NOT NULL,
    finished_at TEXT,
    error TEXT
);

-- Layer of a package, set by an administrator (spec 001).
CREATE TABLE IF NOT EXISTS layer_rules (
    id INTEGER PRIMARY KEY,
    repository TEXT,
    path_prefix TEXT,
    package_manager TEXT,
    layer TEXT NOT NULL,
    note TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- Layers of each image (ECR manifest) and whether they come from the base image.
CREATE TABLE IF NOT EXISTS image_layers (
    image_hash TEXT NOT NULL,
    repository TEXT NOT NULL,
    position INTEGER NOT NULL,
    digest TEXT NOT NULL,
    origin TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_by TEXT,
    read_at TEXT NOT NULL,
    PRIMARY KEY (image_hash, position)
);
CREATE INDEX IF NOT EXISTS idx_image_layers_digest ON image_layers(digest);

-- What identifies an artifact, in an image or in a project.
CREATE TABLE IF NOT EXISTS artifact_fingerprints (
    side TEXT NOT NULL,
    owner TEXT NOT NULL,
    kind TEXT NOT NULL,
    ident TEXT NOT NULL,
    version TEXT,
    location TEXT NOT NULL,
    revision TEXT
);
CREATE INDEX IF NOT EXISTS idx_artifact_fingerprints_owner ON artifact_fingerprints(side, owner);
CREATE INDEX IF NOT EXISTS idx_artifact_fingerprints_ident ON artifact_fingerprints(kind, ident);

-- Suggested image <-> project links, and the decisions taken on them.
CREATE TABLE IF NOT EXISTS link_suggestions (
    repository TEXT NOT NULL,
    project_key TEXT NOT NULL,
    project_name TEXT NOT NULL,
    score INTEGER NOT NULL,
    evidence TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'proposed',
    computed_at TEXT NOT NULL,
    decided_by TEXT,
    decided_at TEXT,
    PRIMARY KEY (repository, project_key)
);

CREATE TABLE IF NOT EXISTS binary_facts (
    layer TEXT NOT NULL,
    archive TEXT NOT NULL,
    format INTEGER NOT NULL,
    facts TEXT NOT NULL,
    analysed_at TEXT NOT NULL,
    PRIMARY KEY (layer, archive)
);

CREATE TABLE IF NOT EXISTS binary_analyses (
    cve TEXT NOT NULL,
    target_key TEXT NOT NULL,
    label TEXT NOT NULL,
    status TEXT NOT NULL,
    progress TEXT,
    symbols TEXT NOT NULL DEFAULT '[]',
    started_at TEXT NOT NULL,
    started_by TEXT NOT NULL,
    finished_at TEXT,
    error TEXT,
    result TEXT,
    PRIMARY KEY (cve, target_key)
);

CREATE TABLE IF NOT EXISTS usage_analyses (
    cve TEXT NOT NULL,
    project_key TEXT NOT NULL,
    project_name TEXT NOT NULL,
    status TEXT NOT NULL,
    symbols TEXT NOT NULL DEFAULT '[]',
    started_at TEXT NOT NULL,
    started_by TEXT NOT NULL,
    finished_at TEXT,
    error TEXT,
    result TEXT,
    PRIMARY KEY (cve, project_key)
);

-- Microsoft Defender connector (defender.rs): one Entra ID application, the
-- client secret sealed with the instance key.
CREATE TABLE IF NOT EXISTS defender_connection (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    tenant_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    sealed TEXT NOT NULL,
    secret_hint TEXT,
    machines INTEGER NOT NULL DEFAULT 1,
    images INTEGER NOT NULL DEFAULT 0,
    subscriptions TEXT,
    scope TEXT,
    scope_confirmed_all INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    scope_changed_at TEXT,
    scope_changed_by TEXT,
    validated_at TEXT,
    status TEXT
);

-- Defender machines as last read, in the review scope or not.
CREATE TABLE IF NOT EXISTS defender_machines (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    os_platform TEXT,
    os_version TEXT,
    kind TEXT,
    rbac_group TEXT,
    tags TEXT,
    last_seen TEXT,
    in_scope INTEGER NOT NULL DEFAULT 0,
    seen_at TEXT
);

CREATE TABLE IF NOT EXISTS defender_syncs (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    scan_id INTEGER,
    trigger TEXT,
    started_at TEXT,
    finished_at TEXT,
    result TEXT,
    items INTEGER,
    machines TEXT,
    error TEXT
);
ALTER TABLE sonar_connection ADD COLUMN insecure_tls INTEGER NOT NULL DEFAULT 0;
ALTER TABLE gitlab_connection ADD COLUMN insecure_tls INTEGER NOT NULL DEFAULT 0;
ALTER TABLE code_index ADD COLUMN content TEXT;
ALTER TABLE findings ADD COLUMN sources TEXT;
ALTER TABLE findings ADD COLUMN machine_id TEXT;
ALTER TABLE findings ADD COLUMN read_at TEXT;
