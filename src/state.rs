use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex as StdMutex};

use chrono::{DateTime, Utc};
use tokio::sync::Mutex;

use crate::config::Config;
use crate::credentials::Credentials;
use crate::crypto::SecretBox;
use crate::db::DbPool;

#[derive(Clone)]
pub struct AppState {
    pub inner: Arc<Inner>,
}

pub struct Inner {
    pub config: Config,
    pub pool: DbPool,
    pub credentials: Arc<Credentials>,
    /// Held for the whole duration of a scan: one scan at a time.
    pub scan_lock: Arc<Mutex<()>>,
    pub next_scan: StdMutex<Option<DateTime<Utc>>>,
    pub login_failures: StdMutex<HashMap<IpAddr, (u32, DateTime<Utc>)>>,
    /// Hash of the API bearer token, compared in constant time.
    pub api_token_hash: Option<String>,
    /// Instance key, for secrets other than the AWS ones (SonarQube token).
    pub secrets: SecretBox,
    /// HTTP client for SonarQube (proxy and extra CA as for AWS).
    pub http: reqwest::Client,
}

impl std::ops::Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.inner
    }
}
