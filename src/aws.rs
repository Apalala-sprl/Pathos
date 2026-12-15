//! AWS access: HTTP client (proxy + extra CA), credential selection, the
//! Inspector findings fetch, the Lambda image inventory and STS validation of
//! pasted keys.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result};
use aws_config::stalled_stream_protection::StalledStreamProtectionConfig;
use aws_config::timeout::TimeoutConfig;
use aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_credential_types::Credentials;
use aws_sdk_inspector2::types::{FilterCriteria, NumberFilter, StringComparison, StringFilter};
use aws_smithy_http_client::proxy::ProxyConfig;
use aws_smithy_http_client::tls::{self, TlsContext, TrustStore, rustls_provider::CryptoMode};
use aws_smithy_http_client::{Builder as HttpBuilder, Connector};
use aws_smithy_runtime_api::client::http::SharedHttpClient;
use aws_smithy_types::date_time::Format;
use aws_smithy_types::error::display::DisplayErrorContext;
use serde::{Deserialize, Serialize};

use crate::transform::{RawFinding, RawPackage};

/// Static AWS keys (fallback keys or SSO role credentials).
#[derive(Clone, Serialize, Deserialize)]
pub struct StaticKeys {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    /// Unix seconds, when known.
    pub expires_at: Option<i64>,
}

impl std::fmt::Debug for StaticKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticKeys")
            .field("access_key_id", &hint(&self.access_key_id))
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Last four characters of an access key id, never more.
pub fn hint(access_key_id: &str) -> String {
    let chars: Vec<char> = access_key_id.chars().collect();
    chars[chars.len().saturating_sub(4)..].iter().collect()
}

impl StaticKeys {
    fn provider(&self) -> Credentials {
        Credentials::new(
            &self.access_key_id,
            &self.secret_access_key,
            Some(self.session_token.clone()),
            self.expires_at
                .and_then(|s| u64::try_from(s).ok())
                .map(|s| std::time::UNIX_EPOCH + std::time::Duration::from_secs(s)),
            "pathos",
        )
    }
}

/// Where the credentials of a scan come from (shown in the UI and the scan row).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Sso,
    Fallback,
    Ambient,
}

impl Origin {
    pub fn as_str(self) -> &'static str {
        match self {
            Origin::Sso => "sso",
            Origin::Fallback => "fallback",
            Origin::Ambient => "ambient",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Origin::Sso => "SSO (Identity Center)",
            Origin::Fallback => "Clés de secours",
            Origin::Ambient => "Environnement (rôle IAM / profil)",
        }
    }
}

/// HTTPS client honouring `HTTP(S)_PROXY` / `NO_PROXY`, trusting the system
/// roots (`SSL_CERT_FILE` included) plus an optional extra PEM bundle.
pub fn http_client(extra_ca: Option<&Path>) -> Result<SharedHttpClient> {
    let mut store = TrustStore::default().with_native_roots(true);
    if let Some(path) = extra_ca {
        let pem = std::fs::read(path).with_context(|| format!("lecture de la CA {}", path.display()))?;
        store = store.with_pem_certificate(pem);
    }
    let tls_context = TlsContext::builder().with_trust_store(store).build().context("configuration TLS")?;
    let proxy = ProxyConfig::from_env();
    Ok(HttpBuilder::new().build_with_connector_fn(move |settings, components| {
        let mut builder = Connector::builder();
        builder.set_connector_settings(settings.cloned());
        if let Some(components) = components {
            builder.set_sleep_impl(components.sleep_impl());
        }
        builder
            .proxy_config(proxy.clone())
            .tls_provider(tls::Provider::Rustls(CryptoMode::AwsLc))
            .tls_context(tls_context.clone())
            .build()
    }))
}

/// Base SDK configuration: region, HTTP client and the default credential
/// chain (environment keys, web identity, ECS task role, EC2 instance role,
/// a mounted `~/.aws` profile). Explicit keys override it per client.
///
/// The SDK sets no read timeout by default: behind a proxy that swallows
/// requests, a call would hang forever without a trace. Bounded here so it
/// fails with an error that reaches the journal.
///
/// The stalled-stream guard gives up after 5 s without a byte by default:
/// too short behind chained corporate proxies (Px, NTLM/Kerberos), where
/// opening the tunnel alone can take longer. 30 s here.
pub async fn base_config(region: &str, http: SharedHttpClient) -> SdkConfig {
    let timeouts = TimeoutConfig::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .read_timeout(std::time::Duration::from_secs(60))
        .operation_attempt_timeout(std::time::Duration::from_secs(90))
        .build();
    aws_config::defaults(BehaviorVersion::latest())
        .region(Region::new(region.to_owned()))
        .timeout_config(timeouts)
        .stalled_stream_protection(
            StalledStreamProtectionConfig::enabled().grace_period(std::time::Duration::from_secs(30)).build(),
        )
        .http_client(http)
        .load()
        .await
}

pub fn inspector_client(base: &SdkConfig, keys: Option<&StaticKeys>, region: &str) -> aws_sdk_inspector2::Client {
    let mut builder = aws_sdk_inspector2::config::Builder::from(base).region(Region::new(region.to_owned()));
    if let Some(keys) = keys {
        builder = builder.credentials_provider(keys.provider());
    }
    aws_sdk_inspector2::Client::from_conf(builder.build())
}

pub fn lambda_client(base: &SdkConfig, keys: Option<&StaticKeys>, region: &str) -> aws_sdk_lambda::Client {
    let mut builder = aws_sdk_lambda::config::Builder::from(base).region(Region::new(region.to_owned()));
    if let Some(keys) = keys {
        builder = builder.credentials_provider(keys.provider());
    }
    aws_sdk_lambda::Client::from_conf(builder.build())
}

pub fn ecs_client(base: &SdkConfig, keys: Option<&StaticKeys>, region: &str) -> aws_sdk_ecs::Client {
    let mut builder = aws_sdk_ecs::config::Builder::from(base).region(Region::new(region.to_owned()));
    if let Some(keys) = keys {
        builder = builder.credentials_provider(keys.provider());
    }
    aws_sdk_ecs::Client::from_conf(builder.build())
}

pub fn ecr_client(base: &SdkConfig, keys: Option<&StaticKeys>, region: &str) -> aws_sdk_ecr::Client {
    let mut builder = aws_sdk_ecr::config::Builder::from(base).region(Region::new(region.to_owned()));
    if let Some(keys) = keys {
        builder = builder.credentials_provider(keys.provider());
    }
    aws_sdk_ecr::Client::from_conf(builder.build())
}

/// A container running on ECS, tied to its image by digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RunningContainer {
    pub image_hash: String,
    /// Cluster name (last part of its ARN).
    pub cluster: String,
    /// `service:<name>` for a service task, `family:<name>` for a standalone one.
    pub group: Option<String>,
    /// Task id (last part of its ARN).
    pub task: String,
    pub container: String,
    pub launch_type: Option<String>,
    pub started_at: Option<String>,
}

fn arn_tail(arn: &str) -> String {
    arn.rsplit('/').next().unwrap_or(arn).to_owned()
}

/// ECS tasks are described by batches of at most 100.
const TASKS_PER_DESCRIBE: usize = 100;

/// Containers of the running ECS tasks, in every cluster of the region.
/// Inspector only counts them; this says which ones they are. EKS pods need
/// the Kubernetes API and are not listed.
pub async fn ecs_containers(client: &aws_sdk_ecs::Client) -> Result<Vec<RunningContainer>> {
    use aws_sdk_ecs::types::DesiredStatus;
    let mut out = Vec::new();
    let mut clusters = client.list_clusters().into_paginator().items().send();
    while let Some(cluster) = clusters.next().await {
        let cluster = cluster.map_err(|e| anyhow::anyhow!(error_text(&e)))?;
        let mut task_arns = Vec::new();
        let mut tasks = client
            .list_tasks()
            .cluster(&cluster)
            .desired_status(DesiredStatus::Running)
            .into_paginator()
            .items()
            .send();
        while let Some(task) = tasks.next().await {
            task_arns.push(task.map_err(|e| anyhow::anyhow!(error_text(&e)))?);
        }
        for chunk in task_arns.chunks(TASKS_PER_DESCRIBE) {
            let described = client
                .describe_tasks()
                .cluster(&cluster)
                .set_tasks(Some(chunk.to_vec()))
                .send()
                .await
                .map_err(|e| anyhow::anyhow!(error_text(&e)))?;
            for task in described.tasks() {
                for c in task.containers() {
                    let Some(digest) = c.image_digest().filter(|d| !d.is_empty()) else { continue };
                    out.push(RunningContainer {
                        image_hash: digest.to_owned(),
                        cluster: arn_tail(&cluster),
                        group: task.group().map(str::to_owned),
                        task: task.task_arn().map(arn_tail).unwrap_or_default(),
                        container: c.name().unwrap_or_default().to_owned(),
                        launch_type: task.launch_type().map(|l| l.as_str().to_owned()),
                        started_at: task.started_at().and_then(|d| d.fmt(Format::DateTime).ok()),
                    });
                }
            }
        }
    }
    Ok(out)
}

pub fn error_text<E>(err: &E) -> String
where
    E: std::error::Error,
{
    DisplayErrorContext(err).to_string()
}

fn string_filter(value: &str) -> StringFilter {
    StringFilter::builder().comparison(StringComparison::Equals).value(value).build().expect("comparison and value set")
}

fn ecr_images() -> aws_sdk_inspector2::types::builders::FilterCriteriaBuilder {
    FilterCriteria::builder().resource_type(string_filter("AWS_ECR_CONTAINER_IMAGE"))
}

/// Every ECR image finding, ACTIVE and SUPPRESSED alike.
pub fn all_images() -> FilterCriteria {
    ecr_images().build()
}

/// Findings whose image runs on ECS/EKS (`ecrImageInUseCount ≥ 1`).
pub fn images_in_use() -> FilterCriteria {
    ecr_images().ecr_image_in_use_count(NumberFilter::builder().lower_inclusive(1.0).build()).build()
}

/// Package findings of Lambda functions deployed as a zip archive (those
/// deployed as an image are ECR image findings). A deployed function is in
/// use by definition, so both scopes include them.
pub fn lambda_functions() -> FilterCriteria {
    FilterCriteria::builder()
        .resource_type(string_filter("AWS_LAMBDA_FUNCTION"))
        .finding_type(string_filter("PACKAGE_VULNERABILITY"))
        .build()
}

/// Repository name given to a zip-deployed Lambda function, which has none.
pub const LAMBDA_PREFIX: &str = "lambda/";

/// Inspector accepts at most this many values per filter list.
const HASHES_PER_FILTER: usize = 10;

/// Findings of the given image digests (`sha256:…`), in filter-sized batches.
pub fn images_by_hash<'a>(hashes: impl IntoIterator<Item = &'a String>) -> Vec<FilterCriteria> {
    let hashes: Vec<&String> = hashes.into_iter().collect();
    hashes
        .chunks(HASHES_PER_FILTER)
        .map(|chunk| chunk.iter().fold(ecr_images(), |b, h| b.ecr_image_hash(string_filter(h))).build())
        .collect()
}

/// Every finding matching `criteria`, across all pages.
pub async fn fetch_findings(client: &aws_sdk_inspector2::Client, criteria: FilterCriteria) -> Result<Vec<RawFinding>> {
    let mut pages = client.list_findings().filter_criteria(criteria).max_results(100).into_paginator().send();
    let mut out = Vec::new();
    while let Some(page) = pages.next().await {
        let page = page.map_err(|e| anyhow::anyhow!(error_text(&e)))?;
        out.extend(page.findings().iter().map(map_finding));
    }
    Ok(out)
}

/// `sha256:…` digest of a resolved image URI (`…/repo@sha256:…`).
pub fn digest_of(resolved_image_uri: &str) -> Option<String> {
    let (_, digest) = resolved_image_uri.rsplit_once('@')?;
    digest.starts_with("sha256:").then(|| digest.to_owned())
}

/// Container images run by Lambda functions: digest → functions using it.
///
/// Inspector's usage count only covers ECS and EKS, so Lambda is resolved
/// here: every image-packaged function, its unpublished version (`name`) and
/// the versions behind its aliases (`name:alias`).
pub async fn lambda_images(client: &aws_sdk_lambda::Client) -> Result<BTreeMap<String, BTreeSet<String>>> {
    use aws_sdk_lambda::types::PackageType;
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut functions = client.list_functions().into_paginator().items().send();
    while let Some(function) = functions.next().await {
        let function = function.map_err(|e| anyhow::anyhow!(error_text(&e)))?;
        if function.package_type() != Some(&PackageType::Image) {
            continue;
        }
        let Some(name) = function.function_name().map(str::to_owned) else { continue };

        // Qualifier to resolve → labels it stands for.
        let mut qualifiers: BTreeMap<String, Vec<String>> = BTreeMap::new();
        qualifiers.entry("$LATEST".into()).or_default().push(name.clone());
        let mut aliases = client.list_aliases().function_name(&name).into_paginator().items().send();
        while let Some(alias) = aliases.next().await {
            let alias = alias.map_err(|e| anyhow::anyhow!(error_text(&e)))?;
            if let (Some(alias_name), Some(version)) = (alias.name(), alias.function_version()) {
                qualifiers.entry(version.to_owned()).or_default().push(format!("{name}:{alias_name}"));
            }
        }
        for (qualifier, labels) in qualifiers {
            let out_fn = client
                .get_function()
                .function_name(&name)
                .qualifier(&qualifier)
                .send()
                .await
                .map_err(|e| anyhow::anyhow!(error_text(&e)))?;
            let digest = out_fn.code().and_then(|c| c.resolved_image_uri()).and_then(digest_of);
            if let Some(digest) = digest {
                out.entry(digest).or_default().extend(labels);
            }
        }
    }
    Ok(out)
}

fn some(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_owned())
}

fn map_finding(f: &aws_sdk_inspector2::types::Finding) -> RawFinding {
    let details = f.package_vulnerability_details();
    let resource = f.resources().first();
    let image = resource.and_then(|r| r.details()).and_then(|d| d.aws_ecr_container_image());
    let function = resource.and_then(|r| r.details()).and_then(|d| d.aws_lambda_function());
    // A zip-deployed function stands in for an image: `lambda/<name>`, its
    // code hash and version, runtime as tag, in use since it is deployed.
    let (repository_name, image_hash, image_tags, in_use_count) = match (image, function) {
        (Some(i), _) => {
            (some(i.repository_name()), some(i.image_hash()), Some(i.image_tags().to_vec()), i.in_use_count())
        }
        (None, Some(l)) => (
            some(l.function_name()).map(|n| format!("{LAMBDA_PREFIX}{n}")),
            some(l.code_sha256()).map(|h| format!("lambda:{}:{h}", l.version())),
            Some(vec![l.runtime().as_str().to_owned(), format!("version {}", l.version())]),
            Some(1),
        ),
        (None, None) => (None, None, None, None),
    };
    RawFinding {
        finding_arn: some(f.finding_arn()),
        vulnerability_id: details.map(|d| d.vulnerability_id()).and_then(some),
        title: f.title().and_then(some),
        severity: some(f.severity().as_str()),
        status: some(f.status().as_str()),
        description: some(f.description()),
        exploit_available: f.exploit_available().map(|e| e.as_str().to_owned()),
        fix_available: f.fix_available().map(|e| e.as_str().to_owned()),
        inspector_score: f.inspector_score(),
        epss_score: f.epss().map(|e| e.score()),
        repository_name,
        image_hash,
        image_tags,
        in_use_count,
        last_in_use_at: image.and_then(|i| i.last_in_use_at()).and_then(|d| d.fmt(Format::DateTime).ok()),
        resource_arn: resource.map(|r| r.id()).and_then(some),
        remediation: f.remediation().and_then(|r| r.recommendation()).and_then(|r| r.text()).and_then(some),
        packages: details
            .map(|d| {
                d.vulnerable_packages()
                    .iter()
                    .map(|p| RawPackage {
                        name: some(p.name()),
                        version: some(p.version()),
                        package_manager: p.package_manager().map(|m| m.as_str().to_owned()),
                        file_path: p.file_path().and_then(some),
                        fixed_in_version: p.fixed_in_version().and_then(some),
                        source_layer_hash: p.source_layer_hash().and_then(some),
                        remediation: p.remediation().and_then(some),
                    })
                    .collect()
            })
            .unwrap_or_default(),
    }
}

pub struct Identity {
    pub account_id: String,
    pub principal_arn: String,
}

/// Prove pasted keys work with `sts:GetCallerIdentity`. The client is built
/// from the pasted values only, never from the ambient chain.
pub async fn validate_keys(base: &SdkConfig, keys: &StaticKeys) -> Result<Identity, String> {
    let conf = aws_sdk_sts::config::Builder::from(base).credentials_provider(keys.provider()).build();
    let out = aws_sdk_sts::Client::from_conf(conf).get_caller_identity().send().await.map_err(|e| error_text(&e))?;
    Ok(Identity {
        account_id: out.account().unwrap_or_default().to_owned(),
        principal_arn: out.arn().unwrap_or_default().to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hint_is_last_four() {
        assert_eq!(hint("ASIAABCDEFGH1234"), "1234");
        assert_eq!(hint("AB"), "AB");
    }

    #[test]
    fn debug_never_prints_secrets() {
        let keys = StaticKeys {
            access_key_id: "ASIAXXXXXXXX9999".into(),
            secret_access_key: "very-secret".into(),
            session_token: "token-value".into(),
            expires_at: None,
        };
        let text = format!("{keys:?}");
        assert!(!text.contains("very-secret") && !text.contains("token-value") && !text.contains("ASIAXXXX"));
    }
}
