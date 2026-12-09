//! # Asherah Config
//!
//! Shared configuration types for Asherah language bindings. Handles
//! environment variable transport, config option parsing, and factory
//! construction from JSON or environment-based configuration.

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use std::collections::HashMap;

#[cfg(feature = "net")]
type Factory = asherah::session::PublicFactory<
    asherah::aead::AES256GCM,
    asherah::builders::DynKms,
    asherah::builders::DynMetastore,
>;

#[derive(Clone, Debug, Deserialize, Default)]
#[serde(default)]
pub struct ConfigOptions {
    #[serde(rename = "ServiceName")]
    pub service_name: Option<String>,
    #[serde(rename = "ProductID")]
    pub product_id: Option<String>,
    #[serde(rename = "ExpireAfter")]
    pub expire_after: Option<i64>,
    #[serde(rename = "CheckInterval")]
    pub check_interval: Option<i64>,
    #[serde(rename = "Metastore")]
    pub metastore: Option<String>,
    #[serde(rename = "ConnectionString")]
    pub connection_string: Option<String>,
    #[serde(rename = "ReplicaReadConsistency")]
    pub replica_read_consistency: Option<String>,
    #[serde(rename = "DynamoDBEndpoint")]
    pub dynamo_db_endpoint: Option<String>,
    #[serde(rename = "DynamoDBRegion")]
    pub dynamo_db_region: Option<String>,
    #[serde(rename = "DynamoDBSigningRegion")]
    pub dynamo_db_signing_region: Option<String>,
    #[serde(rename = "DynamoDBTableName")]
    pub dynamo_db_table_name: Option<String>,
    #[serde(rename = "SessionCacheMaxSize")]
    pub session_cache_max_size: Option<u32>,
    #[serde(rename = "SessionCacheDuration")]
    pub session_cache_duration: Option<i64>,
    #[serde(rename = "KMS")]
    pub kms: Option<String>,
    #[serde(rename = "RegionMap")]
    pub region_map: Option<HashMap<String, String>>,
    #[serde(rename = "PreferredRegion")]
    pub preferred_region: Option<String>,
    #[serde(rename = "AwsProfileName")]
    pub aws_profile_name: Option<String>,
    #[serde(rename = "EnableRegionSuffix")]
    pub enable_region_suffix: Option<bool>,
    /// Additional region suffixes to try as a best-effort last resort when a
    /// decrypt would otherwise fail because the row's intermediate-key id does
    /// not match this session's partition (e.g. data written under another
    /// region's suffix). Recovery is always AEAD-authenticated, so a wrong key
    /// can never yield wrong plaintext. The empty suffix is always tried.
    #[serde(rename = "RecoveryRegionSuffixes")]
    pub recovery_region_suffixes: Option<Vec<String>>,
    /// Write recovered keys back under the id/created a row expects, so future
    /// reads fast-path instead of repeating recovery (best-effort, insert-if-
    /// absent, AEAD-verified). Defaults to `true`. Set `false` for read-only
    /// decryptors that lack metastore write permission.
    #[serde(rename = "SelfHealRecoveredKeys")]
    pub self_heal_recovered_keys: Option<bool>,
    /// Emergency escape hatch: run even if the persisted TOFU configuration
    /// drift guard conflicts with this resolved config. The guard is not
    /// rewritten. Env override: `ASHERAH_CONFIG_DRIFT_FORCE_RUN`.
    #[serde(rename = "ConfigDriftForceRun", alias = "ForceRunWithConfigDrift")]
    pub config_drift_force_run: Option<bool>,
    /// Repair escape hatch: replace the persisted TOFU configuration drift
    /// guard with this resolved config. Env override:
    /// `ASHERAH_CONFIG_DRIFT_FORCE_UPDATE`.
    #[serde(
        rename = "ConfigDriftForceUpdate",
        alias = "ForceUpdateConfigDriftGuard"
    )]
    pub config_drift_force_update: Option<bool>,
    #[serde(rename = "EnableSessionCaching")]
    pub enable_session_caching: Option<bool>,
    #[serde(rename = "Verbose")]
    pub verbose: Option<bool>,
    /// SQL metastore DB type (e.g., "mysql", "postgres"). Go compatibility field.
    #[serde(rename = "SQLMetastoreDBType")]
    pub sql_metastore_db_type: Option<String>,
    /// Disable zero-copy optimization.
    #[serde(rename = "DisableZeroCopy")]
    pub disable_zero_copy: Option<bool>,
    /// Enable null data validation.
    #[serde(rename = "NullDataCheck")]
    pub null_data_check: Option<bool>,
    /// Enable canary buffer overflow detection.
    #[serde(rename = "EnableCanaries")]
    pub enable_canaries: Option<bool>,

    // --- Connection Pool ---
    /// Maximum number of open database connections (0 = unlimited).
    /// Alias for ASHERAH_POOL_SIZE. Env: ASHERAH_POOL_MAX_OPEN
    #[serde(rename = "PoolMaxOpen")]
    pub pool_max_open: Option<usize>,
    /// Maximum number of idle connections to retain (default: 2).
    /// Env: ASHERAH_POOL_MAX_IDLE
    #[serde(rename = "PoolMaxIdle")]
    pub pool_max_idle: Option<usize>,
    /// Maximum lifetime of a connection in seconds (0 = unlimited).
    /// Env: ASHERAH_POOL_MAX_LIFETIME
    #[serde(rename = "PoolMaxLifetime")]
    pub pool_max_lifetime: Option<u64>,
    /// Maximum time in seconds a connection can sit idle (0 = unlimited).
    /// Env: ASHERAH_POOL_MAX_IDLE_TIME
    #[serde(rename = "PoolMaxIdleTime")]
    pub pool_max_idle_time: Option<u64>,

    // --- KMS: Static ---
    /// Hex-encoded static master key (for KMS=static).
    #[serde(rename = "StaticMasterKeyHex")]
    pub static_master_key_hex: Option<String>,

    // --- KMS: AWS ---
    /// AWS KMS key ID or ARN (single-region mode).
    #[serde(rename = "KmsKeyId")]
    pub kms_key_id: Option<String>,

    // --- KMS: AWS Secrets Manager ---
    /// Secrets Manager secret ARN or name containing the master key.
    #[serde(rename = "SecretsManagerSecretId")]
    pub secrets_manager_secret_id: Option<String>,

    // --- KMS: HashiCorp Vault Transit ---
    /// Vault server URL (e.g., https://vault.example.com:8200).
    #[serde(rename = "VaultAddr")]
    pub vault_addr: Option<String>,
    /// Vault authentication token (for token auth).
    #[serde(rename = "VaultToken")]
    pub vault_token: Option<String>,
    /// Vault auth method: "kubernetes", "approle", "cert".
    #[serde(rename = "VaultAuthMethod")]
    pub vault_auth_method: Option<String>,
    /// Vault role name (for Kubernetes and AppRole auth).
    #[serde(rename = "VaultAuthRole")]
    pub vault_auth_role: Option<String>,
    /// Vault auth backend mount path (default: auth method name).
    #[serde(rename = "VaultAuthMount")]
    pub vault_auth_mount: Option<String>,
    /// AppRole role ID.
    #[serde(rename = "VaultApproleRoleId")]
    pub vault_approle_role_id: Option<String>,
    /// AppRole secret ID.
    #[serde(rename = "VaultApproleSecretId")]
    pub vault_approle_secret_id: Option<String>,
    /// Path to TLS client certificate PEM (for cert auth).
    #[serde(rename = "VaultClientCert")]
    pub vault_client_cert: Option<String>,
    /// Path to TLS client key PEM (for cert auth).
    #[serde(rename = "VaultClientKey")]
    pub vault_client_key: Option<String>,
    /// Path to Kubernetes service account token (default: /var/run/secrets/...).
    #[serde(rename = "VaultK8sTokenPath")]
    pub vault_k8s_token_path: Option<String>,
    /// Vault Transit key name (required for KMS=vault).
    #[serde(rename = "VaultTransitKey")]
    pub vault_transit_key: Option<String>,
    /// Vault Transit mount path (default: "transit").
    #[serde(rename = "VaultTransitMount")]
    pub vault_transit_mount: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AppliedConfig {
    pub verbose: bool,
    pub enable_session_caching: bool,
    pub enable_canaries: bool,
    /// Bound for the binding-layer session cache (the per-language wrapper
    /// cache that holds language-native session handles, separate from the
    /// Rust core's `PolicyConfig::session_cache_max_size`). Bindings honor
    /// this when caching their own session wrappers; defaults to 1000 to
    /// match the core's default.
    pub session_cache_max_size: usize,
}

use asherah::builders::{
    ConfigDriftGuardOptions, KmsConfig, MetastoreConfig, PolicyConfig, PoolConfig, ResolvedConfig,
    TEST_DEBUG_STATIC_MASTER_KEY_HEX,
};

impl ConfigOptions {
    pub fn from_json(json: &str) -> Result<Self> {
        let cfg = serde_json::from_str(json).context("invalid config JSON")?;
        Ok(cfg)
    }

    pub fn config_drift_guard_options(&self) -> ConfigDriftGuardOptions {
        ConfigDriftGuardOptions {
            allow_mismatch: self.config_drift_force_run.unwrap_or(false),
            force_update: self.config_drift_force_update.unwrap_or(false),
        }
    }

    /// Resolve into a structured config — no env var reads or writes.
    pub fn resolve(&self) -> Result<(ResolvedConfig, AppliedConfig)> {
        // `test-debug-static` is an explicit test-only alias that may use the
        // public test key. Legacy `static` remains supported, but it must
        // provide an explicit key so a missing KMS config cannot silently fall
        // back to static master-key material.
        fn normalize_alias(value: &str) -> String {
            match value.to_lowercase().as_str() {
                "test-debug-memory" => "memory".to_string(),
                "test-debug-sqlite" => "sqlite".to_string(),
                other => other.to_string(),
            }
        }

        let service_name = self
            .service_name
            .as_ref()
            .ok_or_else(|| anyhow!("ServiceName is required"))?
            .clone();
        let product_id = self
            .product_id
            .as_ref()
            .ok_or_else(|| anyhow!("ProductID is required"))?
            .clone();
        let metastore_raw = self
            .metastore
            .as_ref()
            .ok_or_else(|| anyhow!("Metastore is required"))?;
        let metastore_kind = normalize_alias(metastore_raw);

        let pool = PoolConfig {
            max_open: self.pool_max_open,
            max_idle: self.pool_max_idle,
            max_lifetime_s: self.pool_max_lifetime,
            max_idle_time_s: self.pool_max_idle_time,
        };

        let metastore = match metastore_kind.as_str() {
            "memory" => MetastoreConfig::Memory,
            "sqlite" => {
                let conn = self.connection_string.as_ref().ok_or_else(|| {
                    anyhow!("ConnectionString is required when Metastore is sqlite")
                })?;
                MetastoreConfig::Sqlite {
                    path: normalize_sqlite_path(conn),
                }
            }
            "rdbms" => {
                let conn = self.connection_string.as_ref().ok_or_else(|| {
                    anyhow!("ConnectionString is required when Metastore is rdbms")
                })?;
                resolve_rdbms_connection(
                    conn,
                    self.sql_metastore_db_type.as_deref(),
                    self.replica_read_consistency.clone(),
                    pool.clone(),
                )?
            }
            "dynamodb" => {
                let signing_region = self
                    .dynamo_db_signing_region
                    .as_deref()
                    .or(self.dynamo_db_region.as_deref())
                    .map(String::from);
                let endpoint = resolve_dynamodb_endpoint(
                    self.dynamo_db_endpoint.as_deref(),
                    self.dynamo_db_region.as_deref(),
                    self.dynamo_db_signing_region.as_deref(),
                );
                MetastoreConfig::DynamoDb {
                    table: self
                        .dynamo_db_table_name
                        .clone()
                        .unwrap_or_else(|| "EncryptionKey".to_string()),
                    region: signing_region,
                    endpoint,
                    region_suffix: self.enable_region_suffix.unwrap_or(false),
                }
            }
            other => {
                return Err(anyhow!("Unsupported Metastore value: {other}"));
            }
        };

        let aws_profile_name = self.aws_profile_name.clone();

        let kms_raw = self
            .kms
            .as_deref()
            .ok_or_else(|| anyhow!("KMS is required"))?;
        let kms_kind = normalize_alias(kms_raw);
        let kms = match kms_kind.as_str() {
            "static" => KmsConfig::Static {
                key_hex: self
                    .static_master_key_hex
                    .clone()
                    .filter(|key_hex| !key_hex.is_empty())
                    .ok_or_else(|| anyhow!("StaticMasterKeyHex is required when KMS=static"))?,
            },
            "test-debug-static" => KmsConfig::Static {
                key_hex: self
                    .static_master_key_hex
                    .clone()
                    .filter(|key_hex| !key_hex.is_empty())
                    .unwrap_or_else(|| TEST_DEBUG_STATIC_MASTER_KEY_HEX.to_string()),
            },
            "aws" => KmsConfig::Aws {
                region_map: self.region_map.clone(),
                preferred_region: self.preferred_region.clone(),
                key_id: self.kms_key_id.clone(),
                region: self
                    .dynamo_db_signing_region
                    .as_deref()
                    .or(self.dynamo_db_region.as_deref())
                    .map(String::from),
            },
            "secrets-manager" => KmsConfig::SecretsManager {
                secret_id: self.secrets_manager_secret_id.clone().ok_or_else(|| {
                    anyhow!("SecretsManagerSecretId required for KMS=secrets-manager")
                })?,
                region: None,
            },
            "vault" | "vault-transit" => KmsConfig::Vault {
                addr: self
                    .vault_addr
                    .clone()
                    .ok_or_else(|| anyhow!("VaultAddr required for KMS=vault"))?,
                transit_key: self
                    .vault_transit_key
                    .clone()
                    .ok_or_else(|| anyhow!("VaultTransitKey required for KMS=vault"))?,
                transit_mount: self.vault_transit_mount.clone(),
            },
            other => {
                anyhow::bail!("Unknown KMS type '{other}'");
            }
        };

        // Clamp `create_date_precision_s` to `expire_after` when the
        // operator picks a short expiry. The default precision is 60s
        // (set in asherah's CryptoPolicy::default), but when
        // `expire_after < 60` the engine cannot rotate within a
        // precision window and `encrypt` fails with "failed to create
        // or load intermediate key after retry" the second time it's
        // called inside one window after the IK has aged past
        // `expire_after`. This footgun is invisible to language-binding
        // users because no binding exposes `create_date_precision_s`.
        // Auto-clamping is the simplest non-breaking fix: short-expiry
        // configs become functional, longer-expiry configs keep the
        // default precision. T-finding "expire_smaller_than_precision_fails_closed"
        // in `asherah/tests/rotation_timing_edges.rs`.
        let create_date_precision_s = match self.expire_after {
            Some(e) if e > 0 && e < 60 => Some(e),
            _ => None,
        };
        let policy = PolicyConfig {
            expire_key_after_s: self.expire_after,
            create_date_precision_s,
            revoke_check_interval_s: self.check_interval,
            session_cache_max_size: self.session_cache_max_size.map(|v| v as usize),
            session_cache_ttl_s: self.session_cache_duration,
            shared_intermediate_key_cache: None,
            intermediate_key_cache_max_size: None,
        };

        let enable_session_caching = self.enable_session_caching.unwrap_or(true);
        let verbose = self.verbose.unwrap_or(false);
        let enable_canaries = self.enable_canaries.unwrap_or(false);
        let session_cache_max_size = self
            .session_cache_max_size
            .map(|v| v as usize)
            .filter(|v| *v > 0)
            .unwrap_or(1000);

        let resolved = ResolvedConfig {
            service_name,
            product_id,
            region_suffix: None,
            recovery_region_suffixes: self
                .recovery_region_suffixes
                .clone()
                .unwrap_or_default()
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            self_heal_recovered_keys: self.self_heal_recovered_keys.unwrap_or(true),
            aws_profile_name,
            metastore,
            kms,
            policy,
        };

        let applied = AppliedConfig {
            verbose,
            enable_session_caching,
            enable_canaries,
            session_cache_max_size,
        };

        Ok((resolved, applied))
    }
}

fn normalize_sqlite_path(conn: &str) -> String {
    if let Some(stripped) = conn.strip_prefix("sqlite://") {
        stripped.to_string()
    } else {
        conn.to_string()
    }
}

/// Extract Go `go-sql-driver/mysql` `tls` parameter value from a connection string.
/// Splits at the last `@` first so that `?` characters in passwords are not
/// mistaken for the query-string separator.
fn extract_go_mysql_tls(conn: &str) -> Option<String> {
    // Look for query params only in the part after the last '@' (i.e. not in userinfo)
    let after_userinfo = conn.rsplit_once('@').map(|(_, r)| r).unwrap_or(conn);
    let query = after_userinfo.split_once('?').map(|(_, q)| q)?;
    for param in query.split('&') {
        if let Some(("tls", value)) = param.split_once('=') {
            return Some(value.to_string());
        }
    }
    None
}

fn resolve_rdbms_connection(
    conn: &str,
    db_type_hint: Option<&str>,
    replica_consistency: Option<String>,
    pool: PoolConfig,
) -> Result<MetastoreConfig> {
    use asherah::builders::{classify_connection_string, DbKind};

    let kind = classify_connection_string(conn);
    let kind = match kind {
        DbKind::Unknown(s) => match db_type_hint.map(|h| h.to_lowercase()).as_deref() {
            Some("mysql") => DbKind::Mysql(format!("mysql://{s}")),
            Some("postgres" | "postgresql") => DbKind::Postgres(format!("postgres://{s}")),
            _ => DbKind::Unknown(s),
        },
        other => other,
    };

    match kind {
        DbKind::Postgres(url) => Ok(MetastoreConfig::Postgres {
            url,
            replica_consistency,
            pool,
        }),
        DbKind::Mysql(url) => {
            let tls_mode = extract_go_mysql_tls(conn);
            Ok(MetastoreConfig::Mysql {
                url,
                tls_mode,
                replica_consistency,
                pool,
            })
        }
        DbKind::Sqlite(path) => Ok(MetastoreConfig::Sqlite { path }),
        DbKind::Unknown(s) => {
            anyhow::bail!(
                "Unrecognized RDBMS connection string format: '{s}'. \
                 Set SQLMetastoreDBType to 'mysql' or 'postgres', or use a \
                 standard connection URL (mysql://... or postgres://...)"
            );
        }
    }
}

/// Build a factory from structured config — no env var side effects.
#[cfg(feature = "net")]
pub fn factory_from_config(config: &ConfigOptions) -> Result<(Factory, AppliedConfig)> {
    let (mut resolved, applied) = config.resolve()?;
    let mut config_drift_guard = config.config_drift_guard_options();
    merge_runtime_env_overrides(&mut resolved, &mut config_drift_guard);
    let factory = asherah::builders::factory_from_resolved_with_config_drift_guard(
        &resolved,
        config_drift_guard,
    )?;
    Ok((factory, applied))
}

/// Async variant — safe for concurrent use since no env vars are written.
#[cfg(feature = "net")]
pub async fn factory_from_config_async(config: &ConfigOptions) -> Result<(Factory, AppliedConfig)> {
    let (mut resolved, applied) = config.resolve()?;
    let mut config_drift_guard = config.config_drift_guard_options();
    merge_runtime_env_overrides(&mut resolved, &mut config_drift_guard);
    let factory = asherah::builders::factory_from_resolved_with_config_drift_guard_async(
        &resolved,
        config_drift_guard,
    )
    .await?;
    Ok((factory, applied))
}

/// Union any `RECOVERY_REGION_SUFFIXES` env entries into the resolved config's
/// recovery list (config-provided entries first, then env extras), deduping
/// while preserving order. This gives every language binding the env-based
/// recovery lever even when it has no first-class config field for it yet.
/// Only reads env (never writes), so it is safe for concurrent use.
pub fn merge_runtime_env_overrides(
    resolved: &mut ResolvedConfig,
    config_drift_guard: &mut ConfigDriftGuardOptions,
) {
    fn parse_bool(raw: &str) -> Option<bool> {
        match raw.trim().to_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        }
    }

    if let Ok(raw) = std::env::var("RECOVERY_REGION_SUFFIXES") {
        for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if !resolved.recovery_region_suffixes.iter().any(|s| s == entry) {
                resolved.recovery_region_suffixes.push(entry.to_string());
            }
        }
    }
    // SELF_HEAL_RECOVERED_KEYS env overrides the JSON value when present, so ops
    // can force self-heal on/off (e.g. disable for read-only decryptors).
    if let Ok(raw) = std::env::var("SELF_HEAL_RECOVERED_KEYS") {
        resolved.self_heal_recovered_keys = !matches!(
            raw.trim().to_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        );
    }
    if let Ok(raw) = std::env::var("ASHERAH_CONFIG_DRIFT_FORCE_RUN") {
        if let Some(force_run) = parse_bool(&raw) {
            config_drift_guard.allow_mismatch = force_run;
        }
    }
    if let Ok(raw) = std::env::var("ASHERAH_CONFIG_DRIFT_FORCE_UPDATE") {
        if let Some(force_update) = parse_bool(&raw) {
            config_drift_guard.force_update = force_update;
        }
    }
}

/// Resolve the DynamoDB endpoint URL given the user-supplied
/// `DynamoDBEndpoint` plus `DynamoDBRegion` / `DynamoDBSigningRegion`.
///
/// - Explicit endpoint always wins (user knows best).
/// - When both region fields are set and differ, derive the endpoint URL
///   from `DynamoDBRegion` so SigV4 (driven by `DynamoDBSigningRegion`)
///   can target a different region than the URL — matches canonical
///   Asherah Go's two-knob contract.
/// - All other cases return `None` so the SDK derives the URL from the
///   single configured region.
fn resolve_dynamodb_endpoint(
    explicit: Option<&str>,
    region: Option<&str>,
    signing_region: Option<&str>,
) -> Option<String> {
    if let Some(url) = explicit {
        return Some(url.to_string());
    }
    match (region, signing_region) {
        (Some(r), Some(s)) if r != s => Some(dynamodb_endpoint_for_region(r)),
        _ => None,
    }
}

fn dynamodb_endpoint_for_region(region: &str) -> String {
    format!("https://dynamodb.{region}.{}", aws_dns_suffix(region))
}

fn aws_dns_suffix(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "amazonaws.com.cn"
    } else if region.starts_with("us-iso-") {
        "c2s.ic.gov"
    } else if region.starts_with("us-isob-") {
        "sc2s.sgov.gov"
    } else {
        "amazonaws.com"
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ddb(cfg: ConfigOptions) -> (Option<String>, Option<String>) {
        let (resolved, _) = cfg.resolve().expect("resolve");
        match resolved.metastore {
            MetastoreConfig::DynamoDb {
                region, endpoint, ..
            } => (region, endpoint),
            other => panic!("expected dynamodb metastore, got {other:?}"),
        }
    }

    fn base() -> ConfigOptions {
        ConfigOptions {
            service_name: Some("svc".into()),
            product_id: Some("prod".into()),
            metastore: Some("dynamodb".into()),
            kms: Some("static".into()),
            // Static KMS now requires a key — provide a fixed value so these
            // tests stay focused on metastore resolution.
            static_master_key_hex: Some("00".repeat(32)),
            ..Default::default()
        }
    }

    #[test]
    fn ddb_only_region_set_drives_signing_and_endpoint_resolution() {
        let cfg = ConfigOptions {
            dynamo_db_region: Some("us-east-1".into()),
            ..base()
        };
        let (region, endpoint) = ddb(cfg);
        assert_eq!(region.as_deref(), Some("us-east-1"));
        assert_eq!(endpoint, None, "SDK derives URL from region");
    }

    #[test]
    fn ddb_only_signing_region_set_falls_through_to_signing_region() {
        let cfg = ConfigOptions {
            dynamo_db_signing_region: Some("us-west-2".into()),
            ..base()
        };
        let (region, endpoint) = ddb(cfg);
        assert_eq!(region.as_deref(), Some("us-west-2"));
        assert_eq!(endpoint, None);
    }

    #[test]
    fn ddb_both_set_equal_no_endpoint_override() {
        let cfg = ConfigOptions {
            dynamo_db_region: Some("us-east-1".into()),
            dynamo_db_signing_region: Some("us-east-1".into()),
            ..base()
        };
        let (region, endpoint) = ddb(cfg);
        assert_eq!(region.as_deref(), Some("us-east-1"));
        assert_eq!(endpoint, None);
    }

    #[test]
    fn ddb_split_region_derives_endpoint_from_region_keeps_signing_region() {
        let cfg = ConfigOptions {
            dynamo_db_region: Some("us-east-1".into()),
            dynamo_db_signing_region: Some("us-west-2".into()),
            ..base()
        };
        let (region, endpoint) = ddb(cfg);
        assert_eq!(
            region.as_deref(),
            Some("us-west-2"),
            "SigV4 region from DynamoDBSigningRegion"
        );
        assert_eq!(
            endpoint.as_deref(),
            Some("https://dynamodb.us-east-1.amazonaws.com"),
            "endpoint URL derived from DynamoDBRegion"
        );
    }

    #[test]
    fn ddb_split_region_with_explicit_endpoint_keeps_explicit() {
        let cfg = ConfigOptions {
            dynamo_db_region: Some("us-east-1".into()),
            dynamo_db_signing_region: Some("us-west-2".into()),
            dynamo_db_endpoint: Some(
                "https://vpce-abc123.dynamodb.us-east-1.vpce.amazonaws.com".into(),
            ),
            ..base()
        };
        let (region, endpoint) = ddb(cfg);
        assert_eq!(region.as_deref(), Some("us-west-2"));
        assert_eq!(
            endpoint.as_deref(),
            Some("https://vpce-abc123.dynamodb.us-east-1.vpce.amazonaws.com"),
            "explicit endpoint always wins over derived URL"
        );
    }

    #[test]
    fn ddb_china_partition_endpoint_derivation() {
        assert_eq!(
            dynamodb_endpoint_for_region("cn-north-1"),
            "https://dynamodb.cn-north-1.amazonaws.com.cn"
        );
        assert_eq!(
            dynamodb_endpoint_for_region("cn-northwest-1"),
            "https://dynamodb.cn-northwest-1.amazonaws.com.cn"
        );
    }

    #[test]
    fn ddb_govcloud_partition_uses_amazonaws_com() {
        assert_eq!(
            dynamodb_endpoint_for_region("us-gov-east-1"),
            "https://dynamodb.us-gov-east-1.amazonaws.com"
        );
    }

    #[test]
    fn ddb_iso_partitions() {
        assert_eq!(
            dynamodb_endpoint_for_region("us-iso-east-1"),
            "https://dynamodb.us-iso-east-1.c2s.ic.gov"
        );
        assert_eq!(
            dynamodb_endpoint_for_region("us-isob-east-1"),
            "https://dynamodb.us-isob-east-1.sc2s.sgov.gov"
        );
    }

    fn base_memory() -> ConfigOptions {
        ConfigOptions {
            service_name: Some("svc".into()),
            product_id: Some("prod".into()),
            metastore: Some("memory".into()),
            kms: Some("static".into()),
            static_master_key_hex: Some("00".repeat(32)),
            ..Default::default()
        }
    }

    fn precision(cfg: ConfigOptions) -> Option<i64> {
        let (resolved, _) = cfg.resolve().expect("resolve");
        resolved.policy.create_date_precision_s
    }

    #[test]
    fn precision_clamped_when_expire_is_short() {
        // expire=1 → precision=1 (clamped down from default 60)
        assert_eq!(
            precision(ConfigOptions {
                expire_after: Some(1),
                ..base_memory()
            }),
            Some(1),
            "expire_after=1 must clamp precision to 1"
        );
        // expire=30 → precision=30
        assert_eq!(
            precision(ConfigOptions {
                expire_after: Some(30),
                ..base_memory()
            }),
            Some(30)
        );
        // expire=59 → precision=59 (just under default)
        assert_eq!(
            precision(ConfigOptions {
                expire_after: Some(59),
                ..base_memory()
            }),
            Some(59)
        );
    }

    #[test]
    fn precision_default_when_expire_is_long() {
        // expire=60 → precision=None (default 60 wins)
        assert_eq!(
            precision(ConfigOptions {
                expire_after: Some(60),
                ..base_memory()
            }),
            None,
            "expire_after >= 60 keeps default precision"
        );
        // expire=86400 → precision=None
        assert_eq!(
            precision(ConfigOptions {
                expire_after: Some(86400),
                ..base_memory()
            }),
            None
        );
        // expire=null → precision=None
        assert_eq!(
            precision(ConfigOptions {
                expire_after: None,
                ..base_memory()
            }),
            None
        );
    }

    #[test]
    fn precision_default_for_zero_or_negative_expire() {
        // expire=0 → precision=None (don't clamp; 0 is its own degenerate case)
        assert_eq!(
            precision(ConfigOptions {
                expire_after: Some(0),
                ..base_memory()
            }),
            None
        );
        // expire=-1 → precision=None
        assert_eq!(
            precision(ConfigOptions {
                expire_after: Some(-1),
                ..base_memory()
            }),
            None
        );
    }
}
