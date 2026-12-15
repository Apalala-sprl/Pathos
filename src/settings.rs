//! Scan settings chosen in the UI: the Inspector region and the scope of the
//! import. Stored in `meta`; the environment only provides the default region.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::db::{self, sql::Connection};

/// Commercial regions where Inspector is available, with a French label.
pub const REGIONS: &[(&str, &str)] = &[
    ("eu-west-1", "Europe (Irlande)"),
    ("eu-west-2", "Europe (Londres)"),
    ("eu-west-3", "Europe (Paris)"),
    ("eu-central-1", "Europe (Francfort)"),
    ("eu-central-2", "Europe (Zurich)"),
    ("eu-north-1", "Europe (Stockholm)"),
    ("eu-south-1", "Europe (Milan)"),
    ("eu-south-2", "Europe (Espagne)"),
    ("us-east-1", "États-Unis (Virginie du Nord)"),
    ("us-east-2", "États-Unis (Ohio)"),
    ("us-west-1", "États-Unis (Californie du Nord)"),
    ("us-west-2", "États-Unis (Oregon)"),
    ("ca-central-1", "Canada (Centre)"),
    ("sa-east-1", "Amérique du Sud (São Paulo)"),
    ("me-south-1", "Moyen-Orient (Bahreïn)"),
    ("me-central-1", "Moyen-Orient (EAU)"),
    ("il-central-1", "Israël (Tel Aviv)"),
    ("af-south-1", "Afrique (Le Cap)"),
    ("ap-south-1", "Asie-Pacifique (Mumbai)"),
    ("ap-east-1", "Asie-Pacifique (Hong Kong)"),
    ("ap-southeast-1", "Asie-Pacifique (Singapour)"),
    ("ap-southeast-2", "Asie-Pacifique (Sydney)"),
    ("ap-southeast-3", "Asie-Pacifique (Jakarta)"),
    ("ap-northeast-1", "Asie-Pacifique (Tokyo)"),
    ("ap-northeast-2", "Asie-Pacifique (Séoul)"),
    ("ap-northeast-3", "Asie-Pacifique (Osaka)"),
];

/// Which ECR findings a scan imports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Images running on ECS/EKS (Inspector usage) or behind a Lambda function.
    #[default]
    InUse,
    /// Every ECR image Inspector knows about.
    All,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::InUse => "in_use",
            Scope::All => "all",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "in_use" => Some(Scope::InUse),
            "all" => Some(Scope::All),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Scope::InUse => "Images utilisées",
            Scope::All => "Toutes les images",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSettings {
    pub region: String,
    pub scope: Scope,
}

/// `xx-name-N`, the shape of every AWS region code (opt-in regions included).
pub fn valid_region(region: &str) -> bool {
    let parts: Vec<&str> = region.split('-').collect();
    parts.len() >= 3
        && region.len() <= 25
        && parts[0].len() == 2
        && parts[..parts.len() - 1].iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_lowercase()))
        && parts[parts.len() - 1].bytes().all(|b| b.is_ascii_digit())
        && !parts[parts.len() - 1].is_empty()
}

pub fn region_label(region: &str) -> String {
    match REGIONS.iter().find(|(code, _)| *code == region) {
        Some((code, label)) => format!("{label} — {code}"),
        None => region.to_owned(),
    }
}

pub fn load(conn: &Connection, default_region: &str) -> Result<ScanSettings> {
    let region = db::meta_get(conn, "aws_region")?.filter(|r| valid_region(r)).unwrap_or_else(|| default_region.into());
    let scope = db::meta_get(conn, "scan_scope")?.as_deref().and_then(Scope::parse).unwrap_or_default();
    Ok(ScanSettings { region, scope })
}

pub fn save(conn: &Connection, settings: &ScanSettings) -> Result<()> {
    if !valid_region(&settings.region) {
        bail!("région AWS invalide : {}", settings.region);
    }
    db::meta_set(conn, "aws_region", &settings.region)?;
    db::meta_set(conn, "scan_scope", settings.scope.as_str())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn region_shape() {
        for ok in ["eu-west-3", "us-gov-west-1", "ap-southeast-3", "il-central-1"] {
            assert!(valid_region(ok), "{ok}");
        }
        for bad in ["", "eu-west", "EU-west-3", "eu-west-x", "eu--3", "e-west-3", "eu-west-3; rm"] {
            assert!(!valid_region(bad), "{bad}");
        }
    }

    #[test]
    fn defaults_then_saved_values() {
        let pool = db::test_pool();
        let conn = pool.get().unwrap();
        assert_eq!(load(&conn, "eu-west-3").unwrap(), ScanSettings { region: "eu-west-3".into(), scope: Scope::InUse });
        let chosen = ScanSettings { region: "eu-central-1".into(), scope: Scope::All };
        save(&conn, &chosen).unwrap();
        assert_eq!(load(&conn, "eu-west-3").unwrap(), chosen);
        assert!(save(&conn, &ScanSettings { region: "mars-1".into(), scope: Scope::All }).is_err());
    }
}
