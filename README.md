# Pathos

**AWS Inspector vulnerabilities of the container images you actually run**: triage,
diff between scans, remediation debt.

[![License: PolyForm Shield 1.0.0](https://img.shields.io/badge/license-PolyForm%20Shield%201.0.0-467082)](LICENSE.md)
[![Image](https://img.shields.io/badge/image-ghcr.io%2Fapalala--sprl%2Fpathos-a3d948)](https://github.com/orgs/Apalala-sprl/packages/container/package/pathos)

Amazon Inspector reports hundreds of CVEs, and most of them concern ECR images that no
longer run anywhere. Pathos keeps the findings that matter and answers three questions:

1. which CVEs affect what is **really running**;
2. which ones are **new** since the previous scan;
3. how many are **still to be triaged or to mitigate** (the debt), the rest being mitigated,
   false positive, not exploitable or accepted.

Pathos is a single, self-contained web application: one Docker image (about 66 MB),
PostgreSQL for storage, no other service. It is built in Rust by
[Apalala SRL](https://www.apalala.be).

## Features

| View | What you get |
|---|---|
| **Dashboard** | the organisation's indicators (open CVEs, untriaged, debt, triaged share, debt with an exploit or a fix, vulnerable SBOM components) with targets |
| **Vulnerabilities** | summary tiles and severity breakdown, filters (including *untreated*: not triaged or still to mitigate), labels, sorting, inline triage, a side panel per CVE (description with a copy button, scores, packages and file paths, affected images, decision history, EUVD/NVD links) |
| **Images** | one row per image, broken down by the artefact that carries the vulnerability (war, jar, binary, OS package) with versions and paths; printable report / PDF |
| **Paths** | flat list of image × path × package × CVE, filterable (`WEB-INF/lib`, no path…) |
| **Diff** | new / gone CVEs and usage changes between the last two comparable scans |
| **Debt** | counter, progress, and a quick-triage queue ranked by urgency (severity, public exploit, number of containers) |
| **Triage report** | every triage decision over a period (CVE, entities, assets, decision, who, why), printable / PDF |
| **Machines** | servers swept on private networks or declared by hand, their containers and images, packages checked against OSV.dev or Trivy, and a Mermaid architecture diagram |
| **Scans** | AWS region and scope, history, manual scan, scheduled scan with catch-up at startup |
| **Projects** | links between ECR repositories and SonarQube, GitLab or Gitea projects, added by hand from the lists of images and of visible projects |
| **Code** | browse the code of linked projects (tree, README and Markdown with Mermaid diagrams drawn, files) and search it on several criteria: text, path, extension, import, function called |
| **Diagnostic** | redacted support report (configuration, scans, recent log) to download, copy or send |
| **Administration** | organisations, members, rights profiles, LDAP / Active Directory and OIDC directories, API tokens, signed audit log; AWS access (SSO login, fallback STS keys); SonarQube, GitLab and Gitea connections; network checks (proxy, DNS, TCP, HTTP from the container, also `pathos net-check`). Administrators only, behind the gear icon |

Triage decisions are kept per CVE across scans, with a full history (who, when, why).
CSV and JSON exports are available from the UI and the API.

### What "in use" means

By default a scan imports the findings of **images in use**:

- images running on **ECS or EKS**, according to Inspector's own usage data
  (`ecrImageInUseCount ≥ 1`);
- images behind an **AWS Lambda function**. Inspector does not count Lambda usage, so
  Pathos resolves it itself: every image-packaged function, its unpublished version and
  the versions referenced by its aliases.

You can switch the scope to **all images** that Inspector has scanned. The region and the
scope are chosen in the *Scans* tab. "New" CVEs and the diff always compare two scans of
the same region and scope.

## Installation

### Requirements

- a Linux host with Docker Engine and the Docker Compose v2 plugin;
- outbound access to `ghcr.io` (directly or through the Docker daemon's proxy) and to the
  AWS APIs of your region;
- AWS credentials with the read-only permissions listed in [AWS access](#aws-access).

Install Docker if needed (Debian / Ubuntu shown, other distributions:
<https://docs.docker.com/engine/install/>):

```bash
curl -fsSL https://get.docker.com | sudo sh
```

### Deploy

The image is public: no account and no `docker login` are needed. It also ships its own
deployment files.

```bash
mkdir -p ~/pathos && cd ~/pathos
docker run --rm ghcr.io/apalala-sprl/pathos:2.1.1 compose     > docker-compose.yml
docker run --rm ghcr.io/apalala-sprl/pathos:2.1.1 env-example > .env
```

Generate the instance key and write it into `.env`:

```bash
sed -i "s|^PATHOS_SECRET_KEY=.*|PATHOS_SECRET_KEY=$(docker run --rm ghcr.io/apalala-sprl/pathos:2.1.1 gen-key)|" .env
```

Create the database password (read by the `db` service and by Pathos, uid 65532; keep the
folder private):

```bash
docker run --rm ghcr.io/apalala-sprl/pathos:2.1.1 gen-key > db-password && chmod 644 db-password
```

Then edit `.env` and set at least:

- `PATHOS_ADMIN_PASSWORD`: the first administrator's password (12 characters minimum);
- the AWS access you want to use (see below).

Start it:

```bash
docker compose up -d
docker compose ps        # "healthy" after about 15 seconds
```

The UI listens on `http://127.0.0.1:8090`, on the host only. To reach it from your
network, put it behind a TLS reverse proxy and set `PATHOS_PUBLIC_URL=https://…` (secure
cookies, HSTS) and `PATHOS_TRUST_PROXY=true`, or change `PATHOS_BIND` deliberately.

Sign in as `admin`, choose the region and the scope in *Scans*, and run a first scan.

> Keep the instance key (`PATHOS_SECRET_KEY`) with your backups: without it, the SSO
> tokens and fallback keys stored in the database cannot be decrypted.

### Upgrade

Change the version in `PATHOS_IMAGE` (in `.env`), then:

```bash
docker compose pull && docker compose up -d
```

The database schema is migrated automatically. Pin a version (`2.1.1`) rather than
`latest`.

### From 1.x (SQLite) to 2.0 (PostgreSQL)

2.0 stores everything in PostgreSQL; the 1.x SQLite file is read once by
`pathos migrate-sqlite` and never written. A 1.x started on a 2.x image with its old
`docker-compose.yml` (no database) stops at once and prints the command below.

**In one command**, in the folder holding `docker-compose.yml` and `.env`:

```bash
docker run --rm ghcr.io/apalala-sprl/pathos:2.1.1 upgrade > upgrade.sh && sh upgrade.sh
```

The script stops 1.x, copies `/data` aside, writes the 2.x `docker-compose.yml` (Pathos +
PostgreSQL), sets `PATHOS_IMAGE`, creates `db-password`, runs the verified migration, starts
Pathos and waits until it is healthy. The old compose, the old `.env` and the `/data` copy
are kept next to them, and the script prints how to go back. Re-running it is safe; when
PostgreSQL already holds an earlier migration and 1.x is the reference,
`PATHOS_UPGRADE_REPLACE=1 sh upgrade.sh` saves it with `pg_dump` first, then replaces it.
Volumes you mounted in the old compose (corporate CA, certificates) are carried over; a
`PATHOS_EXTRA_CA_FILE` that no volume provides stops the script with the line to add. Other
changes (ports, networks) are to be carried over by hand: the script prints the `diff` command.

**By hand**:

1. Keep the same `PATHOS_SECRET_KEY` (or `/data/secret.key`, on the same volume).
2. Take the 2.0 `docker-compose.yml` (`compose` command) and create `db-password` as above.
3. Start the database only, then migrate:

   ```bash
   docker compose up -d db
   docker compose run --rm pathos migrate-sqlite
   docker compose up -d
   ```

`migrate-sqlite` copies every table in one transaction, then compares both sides (row
counts and a SHA-256 of the rows in key order) before committing; it prints one line per
table. Exit code 0: migrated and recorded; 1: refused before writing (target not empty,
another instance key, unknown schema); 2: failed during the copy, nothing kept. A 2.0
that already started on an empty database is overwritten with `--replace`; another file
is read with `--from <file>`. While the database is empty and `pathos.db` is present,
2.0 refuses to start (`PATHOS_START_EMPTY=true` overrides).

**Going back**: stop 2.0 and start the 1.9.3 image on the same `pathos-data` volume: it
finds its SQLite file as it was before the migration. Changes made in 2.0 are not carried
back.

### Your own PostgreSQL

Set `PATHOS_DATABASE_URL=postgres://pathos@pg.example.com:5432/pathos?sslmode=verify-full`
(never a password in the URL) and `PATHOS_DATABASE_PASSWORD_FILE`. Remote hosts are only
reached over verified TLS; a private CA goes in `PATHOS_EXTRA_CA_FILE`. The account needs
to create tables in its own database (`CREATE` on the database or schema); no superuser.
The password appears nowhere: logs, diagnostic and administration show
`user@host:port/base (TLS mode)` only.

### Code browser

*Code* lists every project of the connectors (SonarQube, GitLab, Gitea), linked to an image or not (filter *Linked to an image*), and browses their code from the index: folder
tree, README and Markdown rendered (raw HTML is shown as text, images become links, nothing
is loaded from elsewhere, `` ```mermaid `` blocks are drawn as diagrams), files with line numbers and a link to SonarQube or GitLab. Files the
index does not keep (README, Dockerfile, configuration) are read on demand. The
multi-criteria search combines text (case-sensitive or not), path, extensions, imported
module and called function; every criterion given must hold. The usage analysis links each
hit to its line in the browser. *Update* refreshes a project's index in the background.

### Binary analysis (.jar, .war, .ear)

When Inspector places a vulnerable Java library inside an application archive
(`/app/app.jar/BOOT-INF/lib/x.jar`, `portal.war/WEB-INF/lib/x.jar`), the CVE panel offers
*Analyse binaries*: Pathos downloads the image layer that holds the archive from ECR,
extracts it and reads the bytecode of every class. It reports which application classes
use the library, which of its members they call (with method and source line), the named
vulnerable functions found, and the other bundled libraries that use it. Owners are exact:
the packages looked for are those of the bundled jar itself. A layer is read once; the
result is cached. Archives of the server or base image (`tomcat/lib/catalina.jar`) hold no
application and are flagged as such. Layers go through `/data/work` while being read
(up to 4 GB per layer); gzip and uncompressed layers are supported, zstd ones are not.

### Layers: OS, container, application

Every vulnerable package is placed in a **layer**: *OS* (system packages of the image),
*container* (base image, runtimes and servers: JDK, Tomcat, Node.js, PHP…) or
*application* (the application's own code and dependencies), so that each finding goes to
the team that can fix it. Pathos decides from the package type, the file path and the
origin of the image layer holding the file, and shows its reason on every package. The
origin of the layers is read from the ECR manifests after each scan (no layer is
downloaded): a layer shared by images of several repositories comes from a base image.
Lists, image cards and CSV exports filter and count by layer. Administrators fix a wrong
classification with a rule (*Administration › Layers*: repository, path prefix or package
type → layer), applied at once without a new scan.

### Suggested image ↔ project links

*Projects › Compute suggestions* compares what the images contain (Maven coordinates of
their archives, file names and paths) with the manifests (`pom.xml`, `build.gradle`,
`package.json`, `go.mod`, `composer.json`, `Cargo.toml`) and the Dockerfile of every
SonarQube or GitLab project the tokens can read. Each likely link is shown with its score
and evidence; nothing is linked until someone accepts it, and a rejected suggestion is not
proposed again. Maven coordinates come from the binary analysis.

### Lambda functions and ECS containers

Lambda functions deployed as a **zip** archive have their own Inspector findings; they
appear as `lambda/<function>` images. Functions deployed as an image are tied to their ECR
image. For each image, Pathos also lists the **ECS containers** running it (cluster,
service, container) when the credentials allow `ecs:ListClusters`, `ecs:ListTasks` and
`ecs:DescribeTasks`; otherwise the scan notes it and goes on. EKS pods are counted by
Inspector but not listed (that needs the Kubernetes API).

## AWS access

Pathos only reads. Required permissions:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "inspector2:ListFindings",
      "lambda:ListFunctions",
      "lambda:ListAliases",
      "lambda:GetFunction",
      "ecs:ListClusters",
      "ecs:ListTasks",
      "ecs:DescribeTasks",
      "ecr:BatchGetImage",
      "ecr:GetDownloadUrlForLayer"
    ],
    "Resource": "*"
  }]
}
```

The `lambda:*` permissions are only used to find the images run by Lambda functions
(`GetFunction` is only called on image-packaged functions). Without them, scans still
succeed, with a warning, but without the Lambda images. Likewise the `ecs:*` permissions
only serve to list the containers running each image, and the `ecr:*` permissions only
serve the binary analysis and the layer classification (`BatchGetImage` reads the image
manifests; the layer download URL points to S3: allow it through the proxy).

For each scan, Pathos picks credentials in this order:

1. **IAM Identity Center (SSO)**: set `PATHOS_SSO_START_URL`, `PATHOS_SSO_REGION`,
   `PATHOS_SSO_ACCOUNT_ID` and `PATHOS_SSO_ROLE_NAME`, then sign in from *Administration ›
   AWS access* (device code flow: a code and a link to approve in your browser). No AWS CLI and no
   `~/.aws` mount are needed; tokens are encrypted in the database and refreshed
   automatically.
2. **Fallback keys**: temporary STS keys pasted in *Administration › AWS access*, validated with
   `sts:GetCallerIdentity` before being stored encrypted.
3. **Environment**: the standard AWS chain (ECS task role, EC2 instance role, EKS web
   identity, `AWS_*` variables).

Behind a corporate proxy, set `HTTPS_PROXY` / `NO_PROXY`. If the proxy intercepts TLS,
mount your CA certificate and set `PATHOS_EXTRA_CA_FILE` (see the comment in
`docker-compose.yml`).

## SonarQube

Pathos can link each ECR repository to the SonarQube projects that build it (SonarQube
Server or SonarQube Cloud), then checks in their code whether a vulnerable library is
actually used.

1. In *Administration › SonarQube*, enter the server URL (and the organization for
   SonarQube Cloud) and a **user token**. Pathos checks them against the server before
   storing them; the token is encrypted with the instance key and never returned.
2. In *Projects*, pick an image and a project from the two lists and link them. An image
   can come from several projects and a project can feed several images.

The token only needs to **read**. Use a dedicated service account with:

- **Browse** on the projects to link (lists them and their names);
- **See Source Code** on those projects, for the code-usage analysis.

No administration, analysis or *Execute Analysis* permission is needed. A project token
or a global analysis token will not do: they cannot list projects. Calls go through
`HTTPS_PROXY` and trust `PATHOS_EXTRA_CA_FILE`, like the AWS ones.

For a self-signed certificate or an unknown CA, the SonarQube, GitLab and Gitea connections each
have a *Ne pas vérifier le certificat du serveur* box (off by default, flagged *non vérifié*
on the page and logged when saved). Without verification, anyone on the path can read the
token: adding the CA to `PATHOS_EXTRA_CA_FILE` is the better fix.

## GitLab

GitLab is a second way to read the code, independent of SonarQube: useful when SonarQube
is down or does not index a project. In *Administration › GitLab*, enter the server URL and
an access token; Pathos checks them, then encrypts the token like the others. GitLab
projects then appear next to the SonarQube ones in *Projects*, and the usage analysis
reads their default branch.

Token rights, read-only:

- **Type**: preferably a *group access token* on the group holding the projects (it creates
  a dedicated bot account), otherwise a personal token of a service account;
- **Scope**: `read_api` only (list projects, browse the tree, read files). Neither `api`
  nor `write_repository`;
- **Role**: *Reporter* on the projects or the group. *Guest* cannot read the code of a
  private project;
- **Expiry**: GitLab enforces one; renew the token in time (Pathos reports a 401 once it
  has expired).

## Gitea

Gitea (or Forgejo) is a third way to read the code, next to SonarQube and GitLab. In
*Administration › Gitea*, enter the web address of the server (for example
`https://git.example.com`, not the API address) and an access token; Pathos checks them,
then encrypts the token like the others. Gitea repositories then appear in *Projects*, and
the usage analysis reads their default branch. Archived and empty repositories are left out.

Token rights, read-only: preferably a dedicated service account with read access to the
organisations or teams holding the repositories, and a token with the **`read:repository`**
and **`read:user`** scopes only (*Settings › Applications › Generate token*).

A Gitea server entered in *Administration › GitLab* answers 404: the two APIs differ.

## Microsoft Defender

Pathos imports, read-only, the vulnerabilities Microsoft Defender sees: **machines**
(servers and workstations, Defender Vulnerability Management) and **container images**
(Defender for Cloud, read through Azure Resource Graph). In *Administration › Microsoft
Defender*, enter the Entra ID tenant, the application (client) id and a client secret;
Pathos asks Entra ID for a token before storing them, then encrypts the secret like the
others. *Test* checks each source and names a missing permission.

Minimal rights of the Entra ID application:

- **Machines**: application permissions `Machine.Read.All` and `Vulnerability.Read.All` of
  the *WindowsDefenderATP* API, with admin consent;
- **Images**: *Reader* role on each chosen Azure subscription, with Defender for Containers
  enabled there (and Defender's AWS connector for ECR registries);
- **Secret**: note its expiry date; once expired, Pathos suspends the sync and says so.

The **machine scope** picks what enters the reviews: Defender groups, tags, type (server,
workstation), OS, name patterns (`*`, `?`), explicit inclusions and exclusions. Criteria
combine with AND, values of one criterion with OR, exclusions win. A preview shows how many
machines are kept; with no rule, importing the whole fleet must be confirmed.

Findings join Inspector's in the same lists, with their source: the table counts machines
next to images and filters by asset type, the CVE card lists the machines with the software,
installed version and fix, and the per-occurrence decision applies to each machine. An image
seen by both Inspector and Defender (same digest) keeps one line per CVE. Defender's CVSS
joins the score sources. The sync runs after each scan and on demand; a failing source keeps
its previous findings (with the date they were read) without blocking the other. Hosts:
`login.microsoftonline.com`, `api.security.microsoft.com`, `management.azure.com` (in the
network checks). `PATHOS_DEFENDER=false` turns the connector off.

### Code-usage analysis

In a vulnerability's side panel, *Usage in the code* reads, through the SonarQube API, the
sources of every project linked to the affected images (SonarQube, or GitLab's default
branch) and parses them with
[ast-grep](https://ast-grep.github.io) (tree-sitter). For each vulnerable package it reports:

| Verdict | Meaning |
|---|---|
| Function called | a function you named is called in a file that imports the package |
| Possible call | a function of that name is called, but the package's imports cannot be recognised |
| Imported | an `import` / `require` / `using` names the package |
| Declared, not imported | only a manifest mentions it (`package.json`, `pom.xml`, `go.mod`…) |
| Absent from the code | usually brought by the base image or another dependency |
| OS package | a package of the image's distribution, not of the application |

Each hit links to the line in SonarQube or GitLab. Calls of the same name in files that do
not import the package are listed apart (probably another library).

Vulnerable function names are pre-filled from OSV.dev (exact symbols for Go and Rust) and the
GitHub Advisory Database (`vulnerable_functions`, for part of Maven, npm and PyPI).

Pathos keeps a **code index** per project: imports, calls and manifests of each file. It is
read again only when the code changes (new SonarQube analysis, new GitLab commit; on GitLab
only the changed files), so analysing another CVE on the same code needs no download. A box
in the panel forces a full re-read. Supported: JavaScript/TypeScript, Python,
Java/Kotlin/Scala, Go, C#, PHP, Ruby, Rust. Vulnerable function names come from the
advisory (e.g. `yaml.load`, `ObjectMapper.readValue`); they are matched by name, without
type resolution: strong hints, not proof. Up to 5,000 files per project, 1 MB per file.

### Automatic pre-treatment

At the top of each CVE card, Pathos proposes a decision from what it already knows, without
an LLM, with a confidence score. For each image or machine it shows where the package was found
(ECS, Lambda, machine), its layer (OS, container, application), what was looked for, whether it
was found, and the proposal for that occurrence:

| Rule | Proposal | Confidence |
|---|---|---|
| the description names only Windows or macOS, the target runs Linux (or the reverse for a machine) | not exploitable | 90 % with "only", 75 % otherwise |
| kernel package (`linux-libc-dev`, `kernel-headers`…) in a container image | not exploitable | 90 % (75 % if the CVE does not say "kernel") |
| binary analysis: a vulnerable function is called | to mitigate | 90 % (80 % by another library) |
| binary analysis: library bundled, used by no class of the archive | not exploitable | 85 % (70 % without its exact classes) |
| web server (Tomcat, Jetty, nginx…) of an image that only runs as a Lambda function | not exploitable | 70 % (55 % when embedded in the application) |
| code analysis: called / imported / absent from the source | to mitigate 85 % / 55 % · not exploitable 45 % | lowered when files were skipped |

Any proof of use wins over proofs of non-use, and the CVE is proposed *not exploitable* only
when every occurrence is ruled out, at the confidence of the weakest. Source code alone stays
low: code added at build time (framework, generated code) is not in the repository; the binary
analysis reads what actually runs.

*Administration › Options › Automatic pre-treatment* sets a threshold (0 = never, the default):
from that confidence the proposal becomes the CVE's decision, signed *Pathos (pré-traitement)*
with its justification, after each scan and each code or binary analysis. A human decision is
never replaced, and an automatic decision whose proposal no longer holds goes back to the debt.

## Organisations, profiles and directories

One Pathos serves several organisations (customers, subsidiaries). Each one has its own
connectors, scans, triage, code index and members; nothing of one is visible to another.
The database enforces it (row-level security): every query only sees the rows of the
organisation of the request, and a request without one sees nothing. An existing
installation becomes the *default organisation*.

- **Platform administrators** (*Administration › Organisations*) create organisations and
  name their first administrator. They only see an organisation's data as one of its
  members. Suspending an organisation signs its members out and pauses its scheduled scans.
- **Organisation administrators** (*Administration › Organisation*) manage members and
  profiles, entities (departments, teams, projects) and the directory sign-in.
- **Profiles** give *read* or *write* per domain: vulnerabilities and triage, code, scans,
  connectors, machines, organisation administration. Provided: *Lecteur* (read-only),
  *Analyste* (triage), *Administrateur d'organisation*; custom profiles can be added. Rights
  are checked by the server on every page and API call; menus follow them.
- **Entities**: image repositories are attached to an entity by name or prefix (`acme/*`);
  the *Entity* filter of *Vulnerabilities* follows them, and a member limited to an entity
  only sees its assets.
- **Directories**: per organisation, LDAP / Active Directory (`ldaps://`, or `ldap://` with
  StartTLS; certificate always verified, private CA in `PATHOS_EXTRA_CA_FILE`) and OIDC
  (Keycloak, Entra ID: authorisation code with PKCE; return address
  `<PATHOS_PUBLIC_URL>/auth/oidc/callback`). Group mappings turn directory groups into
  profiles; the account is created at the first sign-in and its profiles are recomputed at
  each one. Without a mapped group, no access. Directory passwords are never stored.
- **Switching organisation**: a member of several organisations picks the active one in the
  header.

**Machines.** *Machines* lists the organisation's machines: swept on private networks (TCP on
ports 22, 80, 443, 445, 3389 and 5985, name by reverse DNS, TLS certificate or NetBIOS; /20 at
most) or declared by hand (Internet machines only by hand). With an access account (password,
or an Ed25519 key generated by Pathos whose public key goes to `authorized_keys`, or an
imported one; sealed), Pathos connects over SSH, pins the host key at the first connection and
refuses another one later, and reads (never writes) the OS, the packages (dpkg, rpm, apk) and
the containers (`docker ps`). Vulnerabilities come from Trivy when it is installed on the
machine, otherwise from the organisation's sources (OSV.dev: Debian, Ubuntu, Alpine, Rocky,
Alma). The page shows a collapsible Machine › Container › Image table, linked to the SBOMs of
the images, and a Mermaid architecture diagram. Windows machines are reached through OpenSSH
for Windows.

**Applications.** *Applications* groups what makes up an application: code projects, image
repositories (by name or by a prefix rule such as `portal/*`), containers, machines (one by
one, or every machine of a Defender group) and SBOMs. An application carries an
**importance** (1 to 10) and an **exposure** (Internet, restricted Internet, Intranet,
restricted network, air gap); the code, images, containers and machines attached to it
inherit them (the riskiest application when there are several), and each can **override**
them: a container published behind a proxy becomes restricted Internet, a machine put in air
gap caps its containers. An element no application reaches carries its **own values**,
otherwise the organisation's default (5, Internet, set in *Administration › Organisation*)
flagged « à classer ». Every value shown says where it comes from. An application's sheet
shows its Code › Image › Container › Machine tree, its open CVEs and a link to the
vulnerability list filtered on it (`/?application=<id>`, export included). Every
classification, link or override is written to the audit journal with the old and new value.
Rights come under an *Applications* domain; overriding a container or a machine comes under
the *Machines* domain.

**Risk factor.** The vulnerability list has a **Risk** column (0–100), sortable and
filterable, after EPSS: for each occurrence (image repository or Defender machine), the
effective importance and exposure of the element it is evaluated on (the containers running
the image, their maximum; else the image; the machine) are combined with the displayed CVSS:
`100 × (I/10) × (C/Cmax) × CVSS/10` by default, so a MEDIUM on a critical application exposed
to the Internet comes before a HIGH on an air-gapped internal tool. A CVE's score is the
maximum of its open occurrences (of all, greyed, when every one is treated), within the
entity, label or application chosen. The tooltip explains it (occurrence, element, values and
their origin, coefficient, gravity, formula, raw I × C). A score resting on the organisation's
default classification is flagged « défaut »: `risk_min` never hides it, a banner counts these
CVEs and links to `?context=default`. Organisation administrators choose the formula (product
or weighted sum), the weights, one coefficient per exposure (5, 4, 3, 2, 1 by default), the
share of the CVSS and the default sort (severity or risk) on *Administration › Organisation*,
with a preview; every change is audited. The CSV export adds `risque`, `risque_actif` and
`risque_par_defaut`; `GET /api/v1/cves` and the CVE card give the score and, per occurrence,
the element, the values and their origin. The *Images* page shows each repository's effective
values with a link to classify or attach it.

**Dashboard and labels.** *Tableau de bord* shows the organisation's indicators (open CVEs,
untriaged, debt, triaged share, debt with an exploit or a fix, new CVEs, vulnerable SBOM
components), each narrowed to a severity or a label, with a target; organisation
administrators choose and order them, and `GET /api/v1/kpis` returns the same values.
Labels `key=value` are set on image repositories, applications and machines (Defender machine
tags are read as labels) and filter the vulnerability list.

**API tokens and SBOMs from the CI.** Each organisation creates named API tokens with scopes
(`vulns:read`, `vulns:write`, `scans:write`, `code:read`, `sbom:write`), an optional expiry,
revocable at any time (*Administration › Jetons d'API*); the value is shown once, only its hash
is kept. The OpenAPI 3.1 description is served at `/api/v1/openapi.json`. A CI step sends the
CycloneDX SBOM of what it built; Pathos files it under the asset, keeps the history and checks
the components against the organisation's sources (OSV.dev by default, *Administration ›
Sources*). Gitea Actions / GitHub Actions example:

```yaml
- name: SBOM to Pathos
  run: |
    trivy image --format cyclonedx -o sbom.json "$IMAGE:$TAG"
    curl -fsS -X POST "$PATHOS_URL/api/v1/sbom?asset=$IMAGE&kind=image&version=$TAG"       -H "Authorization: Bearer ${{ secrets.PATHOS_TOKEN }}" -H "Content-Type: application/json"       --data-binary @sbom.json
```

**Signed audit log.** Every sign-in (successful or not), page, API call, change and refusal is
written to the audit log: one hash chain per organisation (plus one for the platform), each
line holding the hash of the previous one and an Ed25519 signature of its own. The signing key
is created at the first start and sealed by the instance key; the public key is shown on
*Administration › Journal*, next to the export (JSON Lines) and the *Verify* button. A line
changed, removed or inserted directly in the database is reported with its number. From the
command line: `docker compose exec pathos pathos audit-verify` (exit code 1 on a fault).

When Pathos connects to PostgreSQL as a superuser (the default of the `postgres` image),
its requests run as the unprivileged `pathos_tenant` role created by the schema, so that
row-level security applies.

## Configuration

All settings are environment variables in `.env`. Every secret also accepts a `_FILE`
form (Docker / Compose secrets), e.g. `PATHOS_ADMIN_PASSWORD_FILE`.

| Variable | Default | Purpose |
|---|---|---|
| `PATHOS_IMAGE` | — | image to run, pinned to a version |
| `PATHOS_BIND`, `PATHOS_PORT` | `127.0.0.1`, `8090` | where the UI is published on the host |
| `PATHOS_SECRET_KEY` | generated in `/data/secret.key` | instance key encrypting stored secrets |
| `PATHOS_ADMIN_USER`, `PATHOS_ADMIN_PASSWORD` | `admin`, random | first account (ignored once an account exists) |
| `PATHOS_AWS_REGION` | `eu-west-3` | default region, changeable in the *Scans* tab |
| `PATHOS_SCAN_INTERVAL_HOURS` | `24` | scheduled scans (`0` disables them) |
| `PATHOS_SSO_*` | — | IAM Identity Center settings (see above) |
| `PATHOS_PUBLIC_URL` | — | public `https://` URL: enables secure cookies and HSTS |
| `PATHOS_TRUST_PROXY` | `false` | trust `X-Forwarded-For` (behind a reverse proxy only) |
| `PATHOS_SESSION_HOURS` | `12` | session lifetime |
| `PATHOS_API_TOKEN` | — | bearer token for `/api/v1/*` (32 characters minimum) |
| `PATHOS_EXTRA_CA_FILE` | — | extra PEM CA bundle (TLS-intercepting proxy, private database CA) |
| `PATHOS_DATABASE_URL` | set by `docker-compose.yml` | `postgres://user@host:port/base?sslmode=…`, without password |
| `PATHOS_DATABASE_PASSWORD_FILE` | `/run/secrets/db-password` | database password (or `PATHOS_DATABASE_PASSWORD`) |
| `PATHOS_DATABASE_POOL` | `8` | connections (1–64) |
| `PATHOS_DATABASE_TIMEOUT_SECONDS` | `10` | connection and query timeout (1–300) |
| `PATHOS_START_EMPTY` | `false` | start on an empty database although a 1.x `pathos.db` is present |
| `HTTPS_PROXY`, `NO_PROXY` | — | outbound proxy |
| `PATHOS_LOG`, `PATHOS_LOG_FORMAT` | `info`, text | log level; `json` for a log collector |
| `PATHOS_SUPPORT_EMAIL`, `PATHOS_SUPPORT_URL` | — | support contact offered on the *Diagnostic* page |
| `PATHOS_DEFENDER` | `true` | Microsoft Defender connector allowed; `false`: no call to Microsoft |
| `PATHOS_ADVISORY_LOOKUP` | `true` | looks up the vulnerable functions published for a CVE on OSV.dev and the GitHub Advisory Database (CVE id only, cached a week) to pre-fill the usage analysis; and the CVSS / EPSS scores on ENISA (EUVD), cve.org and FIRST, after each scan for new CVEs or on demand; and every fixed version of the CVE's packages, one per branch, on OSV.dev (CVE card) |
| `PATHOS_UPDATE_CHECK` | `true` | daily check of the versions published on ghcr.io (tag names only); administrators see a notice when a newer one exists |

## Security

- **Roles**: administrators manage accounts, AWS access and SonarQube; other users read,
  triage and link projects. The first account is an administrator, and the last
  administrator can be neither demoted nor deleted.
- **Authentication is mandatory**: local accounts (Argon2id), server-side sessions (only a
  SHA-256 of the 256-bit token is stored), `HttpOnly; SameSite=Strict` cookies, `Secure`
  and `__Host-` prefix over HTTPS. Login throttling: 10 failures per 15 minutes per IP.
- **CSRF**: per-session token required on every state-changing request, plus an origin check.
- **Secrets at rest** (SSO tokens, fallback keys, SonarQube token) are encrypted with XChaCha20-Poly1305 and
  never returned by the UI or the API. A wrong instance key is detected at startup.
- **Headers**: strict CSP with no inline script or style, `frame-ancestors 'none'`,
  `nosniff`, `no-referrer`, COOP/CORP, HSTS over HTTPS; authenticated pages are not cached.
- **CSV exports** are protected against formula injection.
- **Container**: distroless image without a shell, non-root user (65532), read-only root
  filesystem, all capabilities dropped, `no-new-privileges`, bounded resources.
- **AWS access** is read-only.

## Operations

```bash
docker compose logs -f --tail=100 pathos
docker compose exec pathos pathos user list
docker compose exec pathos pathos user set-admin alice on
printf '%s' 'a new long password' | docker compose exec -T pathos pathos user set-password admin
docker compose exec -T pathos pathos user delete old-account
```

**Backup.** Triage decisions are the valuable data. Dump the database, and keep the
instance key with it (without it, stored secrets cannot be decrypted):

```bash
docker compose exec -T db pg_dump -Fc -U pathos pathos > pathos-$(date +%F).dump
```

Restore into an empty database:

```bash
docker compose stop pathos
docker compose exec -T db pg_restore -U pathos -d pathos --clean --if-exists < pathos-AAAA-MM-JJ.dump
docker compose start pathos
```

**API.** `/api/v1/export/triage.csv` and `/api/v1/export/triage.json` return all triage
decisions, with a session or `Authorization: Bearer <PATHOS_API_TOKEN>`. Scans can be
started with `POST /api/v1/scans`.

## Support and diagnostics

The *Diagnostic* page builds a report for support: version, configuration, recent scans
and errors, credential status and the last 400 log lines. Secrets, key ids, tokens, AWS
account ids and e-mail addresses are masked. Nothing is sent automatically: download or
copy the report, then attach it to an e-mail or a ticket.

If the UI is unreachable:

```bash
docker compose exec -T pathos pathos diagnostic > pathos-diagnostic.txt   # without the log
docker compose logs --tail=500 pathos > pathos-logs.txt
```

For more detail, set `PATHOS_LOG=debug` and restart.

## Image

`ghcr.io/apalala-sprl/pathos` is published when a release goes to production at Apalala,
with the tags `X.Y.Z`, `X.Y`, `X` and `latest`. The OCI labels `org.opencontainers.image.version` and
`org.opencontainers.image.revision` identify the release and the source commit:

```bash
docker buildx imagetools inspect ghcr.io/apalala-sprl/pathos:2.1.1
```

## License

Pathos is licensed under the [PolyForm Shield License 1.0.0](LICENSE.md).
Copyright Apalala SRL.

In short, and without replacing the license text:

- you **may** use Pathos for any purpose, including inside your company and in
  production, and modify it for your own use;
- you **may not** use it to provide a product or service that **competes** with Apalala's
  products, for example by selling or hosting Pathos, or a derivative of it, as an
  offering of your own;
- if you pass the software on, you must pass on the license terms and the
  `Required Notice` line.

The [license text](LICENSE.md) is the only reference. For any other use, such as
commercial redistribution or integration in your own offering, contact
[Apalala SRL](https://www.apalala.be).
