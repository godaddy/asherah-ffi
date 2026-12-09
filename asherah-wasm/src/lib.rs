//! Asherah's envelope core as a WebAssembly module (wasm32-wasip1), embedded by asherah-go-wasm.
//!
//! The module keeps everything asherah-ffi does in Rust: config resolution, the key hierarchy, rotation, key and
//! session caches, region suffixes, recovery and the config drift guard. The host does the I/O through imports:
//! - `asherah.metastore_*`: `EnvelopeKeyRecord` JSON by (id, created), on the host's `*sql.DB` or DynamoDB client;
//! - `asherah.kms_generate_data_key`, `kms_encrypt`, `kms_decrypt`: AWS KMS per region, with the multi-region
//!   envelope (`KekEnvelope`) built here exactly as `kms_aws_envelope.rs` does;
//! - `asherah.log`: the `log` facade, to the host's logger.
//!
//! ABI: inputs are `(ptr, len)` from `asherah_alloc`; results are a packed `u64` (`ptr << 32 | len`) of JSON,
//! `{"ok": ...}` or `{"err": "..."}`, freed by the host with `asherah_free`.
#![allow(unsafe_code)]

mod host;

use std::sync::{Arc, OnceLock};

use asherah::aead::AES256GCM;
use asherah::builders::{DynKms, DynMetastore, KmsConfig, MetastoreConfig};
use asherah::session::PublicFactory;
use asherah::traits::{KeyManagementService, Metastore};
use asherah::types::DataRowRecord;
use serde::Serialize;

type Factory = PublicFactory<AES256GCM, DynKms, DynMetastore>;

static FACTORY: OnceLock<Factory> = OnceLock::new();

#[unsafe(no_mangle)]
pub extern "C" fn asherah_alloc(len: usize) -> *mut u8 {
    let mut v = std::mem::ManuallyDrop::new(Vec::<u8>::with_capacity(len));
    v.as_mut_ptr()
}

/// # Safety
/// `ptr` came from `asherah_alloc` (or a result) with capacity `len`, and is freed once. Its bytes are wiped first:
/// they may be plaintext or key material.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn asherah_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    let mut v = unsafe { Vec::from_raw_parts(ptr, len, len) };
    zeroize::Zeroize::zeroize(&mut v);
}

fn input<'buf>(ptr: *const u8, len: usize) -> &'buf [u8] {
    if len == 0 {
        return &[];
    }
    // SAFETY: the host wrote `len` bytes at `ptr` and keeps them until the call returns.
    unsafe { std::slice::from_raw_parts(ptr, len) }
}

fn pack(b: Vec<u8>) -> u64 {
    let mut b = std::mem::ManuallyDrop::new(b.into_boxed_slice());
    ((b.as_mut_ptr() as u64) << 32) | b.len() as u64
}

#[derive(Serialize)]
enum Out<T> {
    #[serde(rename = "ok")]
    Ok(T),
    #[serde(rename = "err")]
    Err(String),
}

fn result<T: Serialize>(r: anyhow::Result<T>) -> u64 {
    let out = match r {
        Ok(v) => Out::Ok(v),
        Err(e) => Out::Err(format!("{e:#}")),
    };
    pack(
        serde_json::to_vec(&out)
            .unwrap_or_else(|_| br#"{"err":"asherah: serialize result"}"#.to_vec()),
    )
}

/// Builds the factory from asherah-go's `Config` JSON, resolved by asherah-config like the FFI build. Rdbms and
/// DynamoDB use the host's metastore; AWS KMS the host's KMS clients. Once per module instance.
#[unsafe(no_mangle)]
pub extern "C" fn init(ptr: *const u8, len: usize) -> u64 {
    result((|| {
        host::install_logger();
        let cfg = asherah_config::ConfigOptions::from_json(std::str::from_utf8(input(ptr, len))?)?;
        let (mut resolved, _applied) = cfg.resolve()?;
        let mut guard = cfg.config_drift_guard_options();
        asherah_config::merge_runtime_env_overrides(&mut resolved, &mut guard);

        let crypto = Arc::new(AES256GCM::new());
        let store: Arc<dyn Metastore> = match &resolved.metastore {
            // Memory too: the host's, so every instance of the module shares one store as the FFI build's factory does.
            MetastoreConfig::Memory
            | MetastoreConfig::Mysql { .. }
            | MetastoreConfig::Postgres { .. } => Arc::new(host::Store::new(None)),
            MetastoreConfig::DynamoDb {
                region,
                region_suffix,
                ..
            } => {
                // As metastore_dynamodb.rs: the suffix is the client's region, the configured one else the SDK's.
                let suffix = match (region_suffix, region) {
                    (false, _) => None,
                    (true, Some(r)) => Some(r.clone()),
                    (true, None) => Some(host::default_region()?),
                };
                if suffix.as_deref() == Some("") {
                    anyhow::bail!(
                        "DynamoDB metastore: region_suffix=true but no AWS region resolved. \
                         Set AWS_REGION (or DynamoDBRegion) explicitly."
                    );
                }
                Arc::new(host::Store::new(suffix))
            }
            MetastoreConfig::Sqlite { .. } => {
                anyhow::bail!("asherah-go-wasm: the sqlite metastore is not supported")
            }
        };
        let kms: Arc<dyn KeyManagementService> = match &resolved.kms {
            KmsConfig::Static { key_hex } => {
                log::warn!(
                    "Using static master key. This is for testing only — do NOT use in production."
                );
                let mut key = asherah::builders::decode_static_key_hex(key_hex)?;
                Arc::new(asherah::kms::StaticKMS::new(
                    crypto.clone(),
                    std::mem::take(&mut *key),
                )?)
            }
            KmsConfig::Aws {
                region_map,
                preferred_region,
                key_id,
                region,
            } => {
                let (entries, preferred) = match region_map {
                    Some(m) => asherah::builders::order_region_map(m, preferred_region.as_deref())?,
                    None => {
                        let key = key_id
                            .clone()
                            .ok_or_else(|| anyhow::anyhow!("KMS_KEY_ID required for KMS=aws"))?;
                        // The envelope records the client's region: the configured one, else the SDK's.
                        let region = match region {
                            Some(r) => r.clone(),
                            None => host::default_region()?,
                        };
                        (vec![(region, key)], 0)
                    }
                };
                Arc::new(host::AwsKms::new(crypto.clone(), entries, preferred)?)
            }
            KmsConfig::SecretsManager { .. } | KmsConfig::Vault { .. } => {
                anyhow::bail!("asherah-go-wasm: only static and aws KMS are supported")
            }
        };

        let f = asherah::builders::factory_from_resolved_with_backends(
            &resolved, guard, store, kms, crypto,
        )?;
        FACTORY
            .set(f)
            .map_err(|_| anyhow::anyhow!("asherah: init called twice"))
    })())
}

fn factory() -> anyhow::Result<&'static Factory> {
    FACTORY
        .get()
        .ok_or_else(|| anyhow::anyhow!("asherah: init not called"))
}

fn partition<'buf>(p: *const u8, l: usize) -> anyhow::Result<&'buf str> {
    let id = std::str::from_utf8(input(p, l))?;
    if id.is_empty() {
        anyhow::bail!("partition ID cannot be empty");
    }
    Ok(id)
}

/// `(partition, plaintext)` to the DataRowRecord JSON (asherah-ffi's `to_json_fast` bytes).
#[unsafe(no_mangle)]
pub extern "C" fn encrypt(pp: *const u8, pl: usize, dp: *const u8, dl: usize) -> u64 {
    result((|| {
        asherah::limits::check_plaintext_len(dl)?;
        let drr = factory()?
            .get_session(partition(pp, pl)?)
            .encrypt(input(dp, dl))?;
        Ok(RawJson(drr.to_json_fast()))
    })())
}

/// `(partition, DataRowRecord JSON)` to the plaintext, base64 so binary payloads survive JSON.
#[unsafe(no_mangle)]
pub extern "C" fn decrypt(pp: *const u8, pl: usize, dp: *const u8, dl: usize) -> u64 {
    result((|| {
        asherah::limits::check_ciphertext_len(dl)?;
        let drr: DataRowRecord = serde_json::from_slice(input(dp, dl))
            .map_err(|e| anyhow::anyhow!("invalid JSON: {e}"))?;
        let plain =
            zeroize::Zeroizing::new(factory()?.get_session(partition(pp, pl)?).decrypt(drr)?);
        Ok(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            &*plain,
        ))
    })())
}

/// A JSON document passed through as-is.
struct RawJson(String);

impl Serialize for RawJson {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serde_json::value::RawValue::from_string(self.0.clone())
            .map_err(serde::ser::Error::custom)?
            .serialize(s)
    }
}
