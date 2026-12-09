//! The host imports and the Metastore / KeyManagementService / logger built on them.

use std::sync::Arc;

use asherah::traits::{KeyManagementService, Metastore, AEAD};
use asherah::types::EnvelopeKeyRecord;
use zeroize::Zeroizing;

#[link(wasm_import_module = "asherah")]
unsafe extern "C" {
    // Each writes `(ptr, len)` of a buffer from `asherah_alloc` (ownership passes to the guest) to `out` and returns
    // 0 for ok, 1 for "none" (no such row, or a store that lost the insert race) and 2 for an error (the message).
    fn metastore_load(id: *const u8, id_len: usize, created: i64, out: *mut u32) -> u32;
    fn metastore_load_latest(id: *const u8, id_len: usize, out: *mut u32) -> u32;
    fn metastore_store(
        id: *const u8,
        id_len: usize,
        created: i64,
        ekr: *const u8,
        ekr_len: usize,
        out: *mut u32,
    ) -> u32;
    fn metastore_upsert(
        id: *const u8,
        id_len: usize,
        created: i64,
        ekr: *const u8,
        ekr_len: usize,
        out: *mut u32,
    ) -> u32;
    /// The AWS SDK's default region (AWS_REGION, the profile, IMDS), for a DynamoDB table or KMS key configured
    /// without one.
    #[link_name = "default_region"]
    fn default_region_import(out: *mut u32) -> u32;

    /// GenerateDataKey (AES_256) with the key in `region`: writes `{"plaintext", "ciphertext", "keyId"}` (base64).
    fn kms_generate_data_key(
        region: *const u8,
        region_len: usize,
        key: *const u8,
        key_len: usize,
        out: *mut u32,
    ) -> u32;
    fn kms_encrypt(
        region: *const u8,
        region_len: usize,
        key: *const u8,
        key_len: usize,
        pt: *const u8,
        pt_len: usize,
        out: *mut u32,
    ) -> u32;
    fn kms_decrypt(
        region: *const u8,
        region_len: usize,
        key: *const u8,
        key_len: usize,
        ct: *const u8,
        ct_len: usize,
        out: *mut u32,
    ) -> u32;

    /// `level` is `log::Level` as 1 (error) to 5 (trace).
    fn log(level: u32, target: *const u8, target_len: usize, msg: *const u8, msg_len: usize);
}

/// Calls an import and takes the buffer it wrote, wiped when dropped (KMS results are key material).
fn call(f: impl FnOnce(*mut u32) -> u32) -> (u32, Zeroizing<Vec<u8>>) {
    let mut out = [0_u32; 2];
    let code = f(out.as_mut_ptr());
    let b = if out[1] == 0 {
        Vec::new()
    } else {
        // SAFETY: the host allocated it with asherah_alloc (capacity == len) and handed it over.
        unsafe { Vec::from_raw_parts(out[0] as usize as *mut u8, out[1] as usize, out[1] as usize) }
    };
    (code, Zeroizing::new(b))
}

fn host_err(b: &[u8]) -> anyhow::Error {
    anyhow::anyhow!("{}", String::from_utf8_lossy(b))
}

pub fn default_region() -> anyhow::Result<String> {
    // SAFETY: the import writes only to `out`.
    let (code, b) = call(|out| unsafe { default_region_import(out) });
    match code {
        0 => Ok(String::from_utf8(b.to_vec())?),
        _ => Err(host_err(&b)),
    }
}

/// The host's metastore (rdbms on `*sql.DB`, or DynamoDB), with DynamoDB's region suffix when enabled.
#[derive(Clone, Debug)]
pub struct Store {
    suffix: Option<String>,
}

impl Store {
    pub fn new(suffix: Option<String>) -> Self {
        Self { suffix }
    }

    fn record(code: u32, b: &[u8]) -> anyhow::Result<Option<EnvelopeKeyRecord>> {
        match code {
            0 => Ok(Some(EnvelopeKeyRecord::from_json_fast(
                std::str::from_utf8(b)?,
            )?)),
            1 => Ok(None),
            _ => Err(host_err(b)),
        }
    }
}

impl Metastore for Store {
    fn load(&self, id: &str, created: i64) -> anyhow::Result<Option<EnvelopeKeyRecord>> {
        // SAFETY: the host reads `id` for the duration of the call and writes only to `out`.
        let (code, b) = call(|out| unsafe { metastore_load(id.as_ptr(), id.len(), created, out) });
        Self::record(code, &b)
    }

    fn load_latest(&self, id: &str) -> anyhow::Result<Option<EnvelopeKeyRecord>> {
        // SAFETY: as for load.
        let (code, b) = call(|out| unsafe { metastore_load_latest(id.as_ptr(), id.len(), out) });
        Self::record(code, &b)
    }

    fn store(&self, id: &str, created: i64, ekr: &EnvelopeKeyRecord) -> anyhow::Result<bool> {
        let j = ekr.to_json_fast();
        // SAFETY: as for load.
        let (code, b) = call(|out| unsafe {
            metastore_store(id.as_ptr(), id.len(), created, j.as_ptr(), j.len(), out)
        });
        match code {
            0 => Ok(true),
            1 => Ok(false),
            _ => Err(host_err(&b)),
        }
    }

    fn upsert_config_drift_guard(
        &self,
        id: &str,
        created: i64,
        ekr: &EnvelopeKeyRecord,
    ) -> anyhow::Result<()> {
        let j = ekr.to_json_fast();
        // SAFETY: as for load.
        let (code, b) = call(|out| unsafe {
            metastore_upsert(id.as_ptr(), id.len(), created, j.as_ptr(), j.len(), out)
        });
        match code {
            0 => Ok(()),
            _ => Err(host_err(&b)),
        }
    }

    fn region_suffix(&self) -> Option<String> {
        self.suffix.clone()
    }
}

/// kms_aws_envelope.rs's `AwsKmsEnvelope` with the KMS calls made by the host: a data key from the preferred
/// region encrypts the system key, and every region's KMS encrypts that data key.
#[derive(Clone)]
#[allow(missing_debug_implementations)]
pub struct AwsKms {
    regions: Vec<(String, String)>,
    preferred: usize,
    aead: Arc<asherah::aead::AES256GCM>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct KekEnvelope {
    #[serde(rename = "encryptedKey", with = "b64")]
    encrypted_key: Vec<u8>,
    #[serde(rename = "kmsKeks")]
    keks: Vec<RegionalKek>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RegionalKek {
    region: String,
    arn: String,
    #[serde(rename = "encryptedKek", with = "b64")]
    encrypted_kek: Vec<u8>,
}

mod b64 {
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        base64::engine::general_purpose::STANDARD
            .decode(String::deserialize(d)?)
            .map_err(serde::de::Error::custom)
    }
}

#[derive(serde::Deserialize)]
struct DataKey {
    #[serde(with = "b64")]
    plaintext: Vec<u8>,
    #[serde(with = "b64")]
    ciphertext: Vec<u8>,
    #[serde(rename = "keyId")]
    key_id: String,
}

impl Drop for DataKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.plaintext);
    }
}

impl AwsKms {
    pub fn new(
        aead: Arc<asherah::aead::AES256GCM>,
        regions: Vec<(String, String)>,
        preferred: usize,
    ) -> anyhow::Result<Self> {
        if regions.is_empty() {
            anyhow::bail!("no kms entries provided");
        }
        let preferred = if preferred < regions.len() {
            preferred
        } else {
            0
        };
        Ok(Self {
            regions,
            preferred,
            aead,
        })
    }
}

fn kms_call(
    f: unsafe extern "C" fn(*const u8, usize, *const u8, usize, *const u8, usize, *mut u32) -> u32,
    region: &str,
    key: &str,
    data: &[u8],
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    // SAFETY: the host reads the three buffers for the duration of the call and writes only to `out`.
    let (code, b) = call(|out| unsafe {
        f(
            region.as_ptr(),
            region.len(),
            key.as_ptr(),
            key.len(),
            data.as_ptr(),
            data.len(),
            out,
        )
    });
    match code {
        0 => Ok(b),
        _ => Err(host_err(&b)),
    }
}

impl KeyManagementService for AwsKms {
    fn encrypt_key(&self, _ctx: &(), key_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
        let (pref_region, pref_key) = &self.regions[self.preferred];
        // SAFETY: as for kms_call.
        let (code, b) = call(|out| unsafe {
            kms_generate_data_key(
                pref_region.as_ptr(),
                pref_region.len(),
                pref_key.as_ptr(),
                pref_key.len(),
                out,
            )
        });
        if code != 0 {
            return Err(host_err(&b));
        }
        let dk: DataKey = serde_json::from_slice(&b)?;
        let encrypted_key = self.aead.encrypt(key_bytes, &dk.plaintext)?;

        let mut keks = Vec::with_capacity(self.regions.len());
        for (i, (region, key)) in self.regions.iter().enumerate() {
            if i == self.preferred {
                keks.push(RegionalKek {
                    region: region.clone(),
                    arn: dk.key_id.clone(),
                    encrypted_kek: dk.ciphertext.clone(),
                });
                continue;
            }
            let ct = kms_call(kms_encrypt, region, key, &dk.plaintext)?;
            keks.push(RegionalKek {
                region: region.clone(),
                arn: key.clone(),
                encrypted_kek: ct.to_vec(),
            });
        }
        Ok(serde_json::to_vec(&KekEnvelope {
            encrypted_key,
            keks,
        })?)
    }

    fn decrypt_key(&self, _ctx: &(), blob: &[u8]) -> anyhow::Result<Vec<u8>> {
        // As kms_aws_envelope.rs: no serde detail in the error (it can quote the envelope).
        let env: KekEnvelope = serde_json::from_slice(blob).map_err(|e| {
            log::error!("AwsKmsEnvelope decrypt_key: invalid envelope JSON: {e}");
            anyhow::anyhow!("invalid KMS envelope JSON")
        })?;

        let mut order: Vec<usize> = (0..self.regions.len()).collect();
        order.swap(0, self.preferred);

        let mut failed = Vec::new();
        for i in order {
            let (region, key) = &self.regions[i];
            let Some(kek) = env.keks.iter().find(|k| &k.region == region) else {
                log::debug!("AwsKmsEnvelope decrypt_key: no KEK for region={region}, skipping");
                continue;
            };
            let dk = match kms_call(kms_decrypt, region, key, &kek.encrypted_kek) {
                Ok(dk) => dk,
                Err(e) => {
                    log::debug!(
                        "AwsKmsEnvelope decrypt_key: KMS Decrypt failed for region={region}: {e:#}"
                    );
                    failed.push(region.clone());
                    continue;
                }
            };
            match self.aead.decrypt(&env.encrypted_key, &dk) {
                Ok(k) => return Ok(k),
                Err(e) => {
                    log::debug!("AwsKmsEnvelope decrypt_key: AEAD decrypt failed for region={region}: {e:#}");
                    failed.push(region.clone());
                }
            }
        }
        let detail = if failed.is_empty() {
            "no matching regions found".to_string()
        } else {
            format!("tried regions: {}", failed.join(", "))
        };
        log::error!("AwsKmsEnvelope decrypt_key: all backends failed: {detail}");
        Err(anyhow::anyhow!(
            "all KMS backends failed to decrypt ({detail})"
        ))
    }
}

struct HostLog;

impl log::Log for HostLog {
    fn enabled(&self, m: &log::Metadata<'_>) -> bool {
        m.level() <= log::max_level()
    }

    fn log(&self, r: &log::Record<'_>) {
        let msg = r.args().to_string();
        let target = r.target();
        // SAFETY: the host only reads the two buffers for the duration of the call.
        unsafe {
            log(
                r.level() as u32,
                target.as_ptr(),
                target.len(),
                msg.as_ptr(),
                msg.len(),
            )
        }
    }

    fn flush(&self) {}
}

static LOGGER: HostLog = HostLog;

/// Forwards `log` to the host at info and above (debug records are per-operation; each would be a host call), and
/// the host's logger filters further. Idempotent.
pub fn install_logger() {
    if log::set_logger(&LOGGER).is_ok() {
        log::set_max_level(log::LevelFilter::Info);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn envelope_matches_kms_aws_envelope_json() {
        let env = KekEnvelope {
            encrypted_key: vec![1, 2, 3, 4, 5],
            keks: vec![RegionalKek {
                region: "us-west-2".into(),
                arn: "arn:k".into(),
                encrypted_kek: vec![9, 8, 7, 6, 5],
            }],
        };
        let j = String::from_utf8(serde_json::to_vec(&env).unwrap()).unwrap();
        assert_eq!(
            j,
            r#"{"encryptedKey":"AQIDBAU=","kmsKeks":[{"region":"us-west-2","arn":"arn:k","encryptedKek":"CQgHBgU="}]}"#
        );
    }
}
