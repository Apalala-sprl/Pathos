-- Projects of every configured connector (SonarQube, GitLab, Gitea), so the
-- code browser lists all the code reachable, linked to an image or not.
CREATE TABLE code_catalog (
    project_key TEXT COLLATE "C" PRIMARY KEY,
    name TEXT COLLATE "C" NOT NULL
);
