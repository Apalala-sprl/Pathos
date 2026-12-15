//! Credential sources other than the ambient chain:
//!
//! * IAM Identity Center (SSO) device-code login, done natively — no awscli,
//!   no `~/.aws` mount. Tokens are sealed in the database.
//! * Fallback STS keys pasted in the UI, sealed in the database.
//!
//! Selection for a scan: valid SSO session → fallback keys → ambient chain.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use aws_config::{Region, SdkConfig};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::aws::{self, Origin, StaticKeys};
use crate::config::SsoConfig;
use crate::crypto::SecretBox;
use crate::db::{self, DbPool, sql::OptionalExtension};

const SSO_CONTEXT: &str = "sso-session-v1";
const FALLBACK_CONTEXT: &str = "fallback-keys-v1";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const FLOW_TIMEOUT: Duration = Duration::from_secs(15 * 60);

#[derive(Serialize, Deserialize)]
struct SsoSecrets {
    client_id: String,
    client_secret: String,
    access_token: String,
    refresh_token: Option<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FlowState {
    Idle,
    Running,
    Connected,
    Failed,
    TimedOut,
}

#[derive(Clone, Debug, Serialize)]
pub struct FlowView {
    pub status: FlowState,
    pub user_code: Option<String>,
    pub verification_url: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SsoStatus {
    pub configured: bool,
    pub valid: bool,
    /// Expired access token that a refresh token can renew without the user.
    pub refreshable: bool,
    pub expires_at: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct FallbackSummary {
    pub present: bool,
    pub account_id: Option<String>,
    pub principal_arn: Option<String>,
    pub validated_at: Option<String>,
    pub access_key_hint: Option<String>,
}

pub struct Credentials {
    pool: DbPool,
    secrets: SecretBox,
    base: SdkConfig,
    sso: Option<SsoConfig>,
    flow: Mutex<FlowView>,
    /// Role keys of the SSO session, per organisation.
    role_cache: Mutex<std::collections::HashMap<i64, StaticKeys>>,
}

/// Cache key of the current organisation (0 outside any).
fn org_key() -> i64 {
    crate::tenant::current().unwrap_or(0)
}

fn unix_now() -> i64 {
    Utc::now().timestamp()
}

impl Credentials {
    pub fn new(pool: DbPool, secrets: SecretBox, base: SdkConfig, sso: Option<SsoConfig>) -> Arc<Self> {
        Arc::new(Self {
            pool,
            secrets,
            base,
            sso,
            flow: Mutex::new(FlowView {
                status: FlowState::Idle,
                user_code: None,
                verification_url: None,
                error: None,
            }),
            role_cache: Mutex::new(std::collections::HashMap::new()),
        })
    }

    pub fn base(&self) -> &SdkConfig {
        &self.base
    }

    pub fn sso_config(&self) -> Option<&SsoConfig> {
        self.sso.as_ref()
    }

    // ── SSO ──────────────────────────────────────────────────────────────

    fn oidc(&self, sso: &SsoConfig) -> aws_sdk_ssooidc::Client {
        let conf = aws_sdk_ssooidc::config::Builder::from(&self.base).region(Region::new(sso.region.clone())).build();
        aws_sdk_ssooidc::Client::from_conf(conf)
    }

    fn portal(&self, sso: &SsoConfig) -> aws_sdk_sso::Client {
        let conf = aws_sdk_sso::config::Builder::from(&self.base).region(Region::new(sso.region.clone())).build();
        aws_sdk_sso::Client::from_conf(conf)
    }

    async fn stored_sso(&self) -> Result<Option<(SsoSecrets, DateTime<Utc>, Option<DateTime<Utc>>)>> {
        let Some(sso) = self.sso.clone() else { return Ok(None) };
        let row = db::run(&self.pool, move |conn| {
            Ok(conn
                .query_row(
                    "SELECT sealed, token_expires_at, client_expires_at FROM sso_session
                     WHERE id = 1 AND start_url = ?1",
                    [&sso.start_url],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?)),
                )
                .optional()?)
        })
        .await?;
        let Some((sealed, token_exp, client_exp)) = row else { return Ok(None) };
        let secrets: SsoSecrets = self.secrets.open_json(SSO_CONTEXT, &sealed)?;
        let token_exp = db::parse_ts(&token_exp).context("expiration du jeton SSO illisible")?;
        Ok(Some((secrets, token_exp, client_exp.as_deref().and_then(db::parse_ts))))
    }

    async fn store_sso(
        &self,
        secrets: &SsoSecrets,
        token_expires_at: DateTime<Utc>,
        client_expires_at: Option<DateTime<Utc>>,
    ) -> Result<()> {
        let sso = self.sso.clone().ok_or_else(|| anyhow!("SSO non configuré"))?;
        let sealed = self.secrets.seal_json(SSO_CONTEXT, secrets)?;
        db::run(&self.pool, move |conn| {
            conn.execute(
                "INSERT INTO sso_session (id, start_url, sealed, token_expires_at, client_expires_at, updated_at)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(org_id, id) DO UPDATE SET start_url = excluded.start_url, sealed = excluded.sealed,
                   token_expires_at = excluded.token_expires_at,
                   client_expires_at = excluded.client_expires_at, updated_at = excluded.updated_at",
                db::sql::params![
                    sso.start_url,
                    sealed,
                    token_expires_at.to_rfc3339(),
                    client_expires_at.map(|d| d.to_rfc3339()),
                    db::now()
                ],
            )?;
            Ok(())
        })
        .await?;
        self.role_cache.lock().await.remove(&org_key());
        Ok(())
    }

    pub async fn sso_status(&self) -> SsoStatus {
        if self.sso.is_none() {
            return SsoStatus { configured: false, valid: false, refreshable: false, expires_at: None };
        }
        match self.stored_sso().await {
            Ok(Some((secrets, exp, _))) => SsoStatus {
                configured: true,
                valid: exp > Utc::now() + chrono::Duration::seconds(60),
                refreshable: secrets.refresh_token.is_some(),
                expires_at: Some(exp.to_rfc3339()),
            },
            Ok(None) => SsoStatus { configured: true, valid: false, refreshable: false, expires_at: None },
            Err(err) => {
                tracing::warn!(error = %err, "session SSO illisible");
                SsoStatus { configured: true, valid: false, refreshable: false, expires_at: None }
            }
        }
    }

    pub async fn flow_view(&self) -> FlowView {
        self.flow.lock().await.clone()
    }

    /// Start the device-code flow; refused while one is running.
    pub async fn start_device_login(self: &Arc<Self>) -> Result<FlowView, LoginError> {
        let sso = self.sso.clone().ok_or(LoginError::NotConfigured)?;
        {
            let mut flow = self.flow.lock().await;
            if flow.status == FlowState::Running {
                return Err(LoginError::AlreadyRunning);
            }
            *flow = FlowView { status: FlowState::Running, user_code: None, verification_url: None, error: None };
        }

        let started = self.begin_device_flow(&sso).await;
        let (client_id, client_secret, client_exp, device_code, interval, expires_in) = match started {
            Ok(v) => v,
            Err(err) => {
                tracing::warn!(error = %err, "démarrage du flux SSO impossible");
                let mut flow = self.flow.lock().await;
                flow.status = FlowState::Failed;
                flow.error = Some(err.to_string());
                return Err(LoginError::Aws(err.to_string()));
            }
        };

        let this = Arc::clone(self);
        crate::tenant::spawn(async move {
            let outcome = this
                .poll_device_flow(&sso, &client_id, &client_secret, client_exp, &device_code, interval, expires_in)
                .await;
            let mut flow = this.flow.lock().await;
            match outcome {
                Ok(()) => {
                    flow.status = FlowState::Connected;
                    flow.user_code = None;
                    flow.verification_url = None;
                    tracing::info!("session SSO établie");
                }
                Err(PollEnd::TimedOut) => {
                    flow.status = FlowState::TimedOut;
                    flow.error = Some("délai de validation dépassé (15 min)".into());
                }
                Err(PollEnd::Failed(msg)) => {
                    tracing::warn!(error = %msg, "échec du flux SSO");
                    flow.status = FlowState::Failed;
                    flow.error = Some(msg);
                }
            }
        });
        Ok(self.flow_view().await)
    }

    #[allow(clippy::type_complexity)]
    async fn begin_device_flow(
        &self,
        sso: &SsoConfig,
    ) -> Result<(String, String, Option<DateTime<Utc>>, String, u64, u64)> {
        let oidc = self.oidc(sso);
        // Reuse a still-valid client registration; register a new one otherwise.
        let reusable = match self.stored_sso().await {
            Ok(Some((s, _, Some(client_exp)))) if client_exp > Utc::now() + chrono::Duration::hours(1) => {
                Some((s.client_id, s.client_secret, Some(client_exp)))
            }
            _ => None,
        };
        let (client_id, client_secret, client_exp) = match reusable {
            Some(v) => v,
            None => {
                let reg = oidc
                    .register_client()
                    .client_name("pathos")
                    .client_type("public")
                    .scopes("sso:account:access")
                    .send()
                    .await
                    .map_err(|e| anyhow!(aws::error_text(&e)))?;
                (
                    reg.client_id().unwrap_or_default().to_owned(),
                    reg.client_secret().unwrap_or_default().to_owned(),
                    DateTime::from_timestamp(reg.client_secret_expires_at(), 0),
                )
            }
        };
        let auth = oidc
            .start_device_authorization()
            .client_id(&client_id)
            .client_secret(&client_secret)
            .start_url(&sso.start_url)
            .send()
            .await
            .map_err(|e| anyhow!(aws::error_text(&e)))?;
        let device_code = auth.device_code().unwrap_or_default().to_owned();
        let url = auth.verification_uri_complete().or(auth.verification_uri()).unwrap_or_default().to_owned();
        // Only an https link is ever handed to the browser.
        if !url.starts_with("https://") {
            anyhow::bail!("URL de validation inattendue");
        }
        {
            let mut flow = self.flow.lock().await;
            flow.user_code = auth.user_code().map(str::to_owned);
            flow.verification_url = Some(url);
        }
        Ok((
            client_id,
            client_secret,
            client_exp,
            device_code,
            u64::try_from(auth.interval()).unwrap_or(5).max(1),
            u64::try_from(auth.expires_in()).unwrap_or(600),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn poll_device_flow(
        &self,
        sso: &SsoConfig,
        client_id: &str,
        client_secret: &str,
        client_exp: Option<DateTime<Utc>>,
        device_code: &str,
        mut interval: u64,
        expires_in: u64,
    ) -> Result<(), PollEnd> {
        use aws_sdk_ssooidc::operation::create_token::CreateTokenError;
        let oidc = self.oidc(sso);
        let deadline = tokio::time::Instant::now() + FLOW_TIMEOUT.min(Duration::from_secs(expires_in));
        loop {
            tokio::time::sleep(Duration::from_secs(interval)).await;
            if tokio::time::Instant::now() >= deadline {
                return Err(PollEnd::TimedOut);
            }
            let result = oidc
                .create_token()
                .client_id(client_id)
                .client_secret(client_secret)
                .grant_type(DEVICE_GRANT)
                .device_code(device_code)
                .send()
                .await;
            match result {
                Ok(token) => {
                    let secrets = SsoSecrets {
                        client_id: client_id.to_owned(),
                        client_secret: client_secret.to_owned(),
                        access_token: token.access_token().unwrap_or_default().to_owned(),
                        refresh_token: token.refresh_token().map(str::to_owned),
                    };
                    let exp = Utc::now() + chrono::Duration::seconds(i64::from(token.expires_in()));
                    return self.store_sso(&secrets, exp, client_exp).await.map_err(|e| PollEnd::Failed(e.to_string()));
                }
                Err(err) => match err.into_service_error() {
                    CreateTokenError::AuthorizationPendingException(_) => {}
                    CreateTokenError::SlowDownException(_) => interval += 5,
                    CreateTokenError::ExpiredTokenException(_) => return Err(PollEnd::TimedOut),
                    CreateTokenError::AccessDeniedException(_) => {
                        return Err(PollEnd::Failed("accès refusé dans le portail SSO".into()));
                    }
                    other => return Err(PollEnd::Failed(aws::error_text(&other))),
                },
            }
        }
    }

    /// Short-lived role credentials from the SSO session, refreshing the
    /// access token with its refresh token when it has expired.
    async fn sso_role_keys(&self) -> Result<Option<StaticKeys>> {
        let Some(sso) = self.sso.clone() else { return Ok(None) };
        {
            let cache = self.role_cache.lock().await;
            if let Some(keys) = cache.get(&org_key())
                && keys.expires_at.is_some_and(|exp| exp > unix_now() + 300)
            {
                return Ok(Some(keys.clone()));
            }
        }
        let Some((mut secrets, exp, client_exp)) = self.stored_sso().await? else { return Ok(None) };
        if exp <= Utc::now() + chrono::Duration::seconds(60) {
            let Some(refresh) = secrets.refresh_token.clone() else { return Ok(None) };
            let token = self
                .oidc(&sso)
                .create_token()
                .client_id(&secrets.client_id)
                .client_secret(&secrets.client_secret)
                .grant_type("refresh_token")
                .refresh_token(refresh)
                .send()
                .await;
            match token {
                Ok(token) => {
                    secrets.access_token = token.access_token().unwrap_or_default().to_owned();
                    if let Some(r) = token.refresh_token() {
                        secrets.refresh_token = Some(r.to_owned());
                    }
                    let exp = Utc::now() + chrono::Duration::seconds(i64::from(token.expires_in()));
                    self.store_sso(&secrets, exp, client_exp).await?;
                }
                Err(err) => {
                    tracing::info!(error = %aws::error_text(&err), "rafraîchissement SSO impossible");
                    return Ok(None);
                }
            }
        }
        let out = self
            .portal(&sso)
            .get_role_credentials()
            .account_id(&sso.account_id)
            .role_name(&sso.role_name)
            .access_token(&secrets.access_token)
            .send()
            .await
            .map_err(|e| anyhow!(aws::error_text(&e)))?;
        let creds = out.role_credentials().ok_or_else(|| anyhow!("réponse SSO sans identifiants"))?;
        let keys = StaticKeys {
            access_key_id: creds.access_key_id().unwrap_or_default().to_owned(),
            secret_access_key: creds.secret_access_key().unwrap_or_default().to_owned(),
            session_token: creds.session_token().unwrap_or_default().to_owned(),
            expires_at: Some(creds.expiration() / 1000),
        };
        self.role_cache.lock().await.insert(org_key(), keys.clone());
        Ok(Some(keys))
    }

    pub async fn sso_logout(&self) -> Result<()> {
        db::run(&self.pool, |conn| {
            conn.execute("DELETE FROM sso_session", [])?;
            Ok(())
        })
        .await?;
        self.role_cache.lock().await.remove(&org_key());
        Ok(())
    }

    // ── Fallback keys ────────────────────────────────────────────────────

    async fn fallback_keys(&self) -> Result<Option<StaticKeys>> {
        let sealed = db::run(&self.pool, |conn| {
            Ok(conn
                .query_row("SELECT sealed FROM fallback_credentials WHERE id = 1", [], |r| r.get::<_, String>(0))
                .optional()?)
        })
        .await?;
        sealed.map(|s| self.secrets.open_json(FALLBACK_CONTEXT, &s)).transpose()
    }

    /// Validate with STS, then store; nothing is stored on failure.
    pub async fn put_fallback(&self, keys: StaticKeys) -> Result<FallbackSummary, String> {
        let identity = aws::validate_keys(&self.base, &keys).await?;
        let sealed = self.secrets.seal_json(FALLBACK_CONTEXT, &keys).map_err(|e| e.to_string())?;
        let hint = aws::hint(&keys.access_key_id);
        db::run(&self.pool, move |conn| {
            conn.execute(
                "INSERT INTO fallback_credentials (id, access_key_hint, sealed, account_id, principal_arn, validated_at)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(org_id, id) DO UPDATE SET access_key_hint = excluded.access_key_hint,
                   sealed = excluded.sealed, account_id = excluded.account_id,
                   principal_arn = excluded.principal_arn, validated_at = excluded.validated_at",
                db::sql::params![hint, sealed, identity.account_id, identity.principal_arn, db::now()],
            )?;
            Ok(())
        })
        .await
        .map_err(|e| e.to_string())?;
        self.fallback_summary().await.map_err(|e| e.to_string())
    }

    pub async fn delete_fallback(&self) -> Result<()> {
        db::run(&self.pool, |conn| {
            conn.execute("DELETE FROM fallback_credentials WHERE id = 1", [])?;
            Ok(())
        })
        .await
    }

    /// Status only: never a secret, a token or the full key id.
    pub async fn fallback_summary(&self) -> Result<FallbackSummary> {
        db::run(&self.pool, |conn| {
            Ok(conn
                .query_row(
                    "SELECT access_key_hint, account_id, principal_arn, validated_at
                     FROM fallback_credentials WHERE id = 1",
                    [],
                    |r| {
                        Ok(FallbackSummary {
                            present: true,
                            access_key_hint: r.get(0)?,
                            account_id: r.get(1)?,
                            principal_arn: r.get(2)?,
                            validated_at: r.get(3)?,
                        })
                    },
                )
                .optional()?
                .unwrap_or(FallbackSummary {
                    present: false,
                    account_id: None,
                    principal_arn: None,
                    validated_at: None,
                    access_key_hint: None,
                }))
        })
        .await
    }

    // ── Selection ────────────────────────────────────────────────────────

    /// Origin the next scan would use, without contacting AWS.
    pub async fn planned_origin(&self) -> Origin {
        let sso = self.sso_status().await;
        if sso.valid || sso.refreshable {
            Origin::Sso
        } else if self.fallback_summary().await.map(|f| f.present).unwrap_or(false) {
            Origin::Fallback
        } else {
            Origin::Ambient
        }
    }

    pub async fn select(&self) -> Result<(Origin, Option<StaticKeys>)> {
        match self.sso_role_keys().await {
            Ok(Some(keys)) => return Ok((Origin::Sso, Some(keys))),
            Ok(None) => {}
            Err(err) => tracing::warn!(error = %err, "identifiants SSO indisponibles"),
        }
        if let Some(keys) = self.fallback_keys().await? {
            return Ok((Origin::Fallback, Some(keys)));
        }
        Ok((Origin::Ambient, None))
    }
}

enum PollEnd {
    TimedOut,
    Failed(String),
}

#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    #[error("SSO non configuré (PATHOS_SSO_START_URL)")]
    NotConfigured,
    #[error("une connexion SSO est déjà en cours")]
    AlreadyRunning,
    #[error("{0}")]
    Aws(String),
}
