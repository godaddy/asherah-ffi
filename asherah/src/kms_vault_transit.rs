use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use once_cell::sync::{Lazy, OnceCell};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::{mpsc, Arc};
use zeroize::Zeroizing;

use crate::traits::KeyManagementService;

// A cancelled OS file read cannot necessarily be interrupted. Bound the number
// of detached workers so repeated cancellations cannot create unlimited threads.
const MAX_VAULT_SETUP_WORKERS: usize = 32;
static VAULT_SETUP_SLOTS: Lazy<Arc<tokio::sync::Semaphore>> =
    Lazy::new(|| Arc::new(tokio::sync::Semaphore::new(MAX_VAULT_SETUP_WORKERS)));

/// Run potentially blocking Vault setup outside both the async executor and
/// Tokio's blocking pool. A cancelled OS read may remain blocked until the OS
/// returns, but it cannot hold up Tokio runtime shutdown.
async fn offload_vault_setup<T: Send + 'static>(
    label: &'static str,
    work: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    offload_vault_setup_with_slots(Arc::clone(&VAULT_SETUP_SLOTS), label, work).await
}

async fn offload_vault_setup_with_slots<T: Send + 'static>(
    slots: Arc<tokio::sync::Semaphore>,
    label: &'static str,
    work: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    let permit = slots
        .acquire_owned()
        .await
        .map_err(|_| anyhow::anyhow!("Vault setup workers are unavailable"))?;
    let (sender, receiver) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name(format!("asherah-vault-{label}"))
        .spawn(move || {
            // The worker owns the permit until the OS operation actually ends,
            // even if the async caller cancels while it is blocked.
            let _permit = permit;
            drop(sender.send(work()));
        })
        .map_err(|e| anyhow::anyhow!("failed to start Vault {label} thread: {e}"))?;
    receiver
        .await
        .map_err(|_| anyhow::anyhow!("Vault {label} thread terminated unexpectedly"))?
}

/// Holds one extra client reference on a dedicated thread so reqwest's final
/// blocking-client shutdown never has to join its runtime on the dropping thread.
struct BlockingVaultClient {
    client: Option<reqwest::blocking::Client>,
    release: Option<mpsc::Sender<()>>,
}

impl BlockingVaultClient {
    fn new(identity: Option<reqwest::Identity>) -> anyhow::Result<Self> {
        let mut builder = reqwest::blocking::Client::builder().use_rustls_tls();
        if let Some(identity) = identity {
            builder = builder.identity(identity);
        }
        let client = builder
            .build()
            .map_err(|e| anyhow::anyhow!("failed to build Vault HTTP client: {e}"))?;
        let owner = client.clone();
        let (release, released) = mpsc::channel::<()>();
        std::thread::Builder::new()
            .name("asherah-vault-client-cleanup".to_string())
            .spawn(move || {
                // The sender is only dropped, never sent to. Once it is gone,
                // the holder's client reference has already been released.
                let _ = released.recv();
                drop(owner);
            })
            .map_err(|e| anyhow::anyhow!("failed to start Vault client cleanup thread: {e}"))?;
        Ok(Self {
            client: Some(client),
            release: Some(release),
        })
    }

    fn client(&self) -> &reqwest::blocking::Client {
        match self.client.as_ref() {
            Some(client) => client,
            None => unreachable!("Vault client is present until drop"),
        }
    }
}

impl Drop for BlockingVaultClient {
    fn drop(&mut self) {
        // Keep the cleanup thread's clone alive until our reference is gone.
        drop(self.client.take());
        drop(self.release.take());
    }
}

/// Lazily initializes the sync client from a zeroizing snapshot of the TLS
/// identity. The snapshot is scrubbed as soon as initialization succeeds.
struct SyncVaultClient {
    identity_pem: Mutex<Option<Zeroizing<Vec<u8>>>>,
    client: OnceCell<BlockingVaultClient>,
}

impl SyncVaultClient {
    fn new(identity_pem: Option<Zeroizing<Vec<u8>>>) -> Self {
        Self {
            identity_pem: Mutex::new(identity_pem),
            client: OnceCell::new(),
        }
    }

    fn client(&self) -> anyhow::Result<&reqwest::blocking::Client> {
        self.client
            .get_or_try_init(|| {
                let mut pem = self.identity_pem.lock();
                let identity = pem
                    .as_ref()
                    .map(|bytes| {
                        reqwest::Identity::from_pem(bytes)
                            .map_err(|e| anyhow::anyhow!("invalid TLS client cert/key: {e}"))
                    })
                    .transpose()?;
                let client = BlockingVaultClient::new(identity)?;
                // Keep the snapshot on failure so a later sync call can retry.
                drop(pem.take());
                Ok(client)
            })
            .map(BlockingVaultClient::client)
    }
}

/// A constructor-time snapshot avoids observing different auth settings after
/// async setup yields. Sensitive values stay in zeroizing buffers.
enum VaultAuth {
    Token(Zeroizing<String>),
    Kubernetes {
        role: Option<String>,
        jwt_path: String,
        mount: String,
    },
    AppRole {
        role_id: Option<String>,
        secret_id: Zeroizing<String>,
        mount: String,
    },
    Cert {
        mount: String,
    },
    Missing,
    Unsupported(String),
}

impl VaultAuth {
    fn from_env() -> Self {
        if let Ok(token) = std::env::var("VAULT_TOKEN") {
            if !token.is_empty() {
                return Self::Token(Zeroizing::new(token));
            }
        }

        let method = std::env::var("VAULT_AUTH_METHOD")
            .unwrap_or_default()
            .to_lowercase();
        match method.as_str() {
            "kubernetes" | "k8s" => Self::Kubernetes {
                role: std::env::var("VAULT_AUTH_ROLE").ok(),
                jwt_path: std::env::var("VAULT_K8S_TOKEN_PATH").unwrap_or_else(|_| {
                    "/var/run/secrets/kubernetes.io/serviceaccount/token".to_string()
                }),
                mount: std::env::var("VAULT_AUTH_MOUNT")
                    .unwrap_or_else(|_| "kubernetes".to_string()),
            },
            "approle" => Self::AppRole {
                role_id: std::env::var("VAULT_APPROLE_ROLE_ID").ok(),
                secret_id: Zeroizing::new(
                    std::env::var("VAULT_APPROLE_SECRET_ID").unwrap_or_default(),
                ),
                mount: std::env::var("VAULT_AUTH_MOUNT").unwrap_or_else(|_| "approle".to_string()),
            },
            "cert" | "tls" => Self::Cert {
                mount: std::env::var("VAULT_AUTH_MOUNT").unwrap_or_else(|_| "cert".to_string()),
            },
            "" => Self::Missing,
            _ => Self::Unsupported(method),
        }
    }
}

/// Vault Transit KMS — uses HashiCorp Vault's Transit secrets engine as an
/// encryption oracle. The master key never leaves Vault.
///
/// # Authentication
///
/// Supports multiple auth methods via environment variables:
///
/// - **Token** (simplest, for dev): `VAULT_TOKEN`
/// - **Kubernetes** (pods): `VAULT_AUTH_METHOD=kubernetes` + `VAULT_AUTH_ROLE`
///   (uses the pod's service account JWT at `/var/run/secrets/kubernetes.io/serviceaccount/token`)
/// - **AppRole** (CI/automation): `VAULT_AUTH_METHOD=approle` + `VAULT_APPROLE_ROLE_ID` + `VAULT_APPROLE_SECRET_ID`
/// - **TLS Certificate** (machine identity): `VAULT_AUTH_METHOD=cert` + `VAULT_CLIENT_CERT` + `VAULT_CLIENT_KEY`
#[allow(missing_debug_implementations)]
pub struct VaultTransitKms {
    sync_client: Arc<SyncVaultClient>,
    async_client: reqwest::Client,
    encrypt_url: String,
    decrypt_url: String,
    /// Vault client token. Wrapped in `Zeroizing` so the bytes are
    /// volatile-wiped when the struct (and any clone) is dropped. T-finding
    /// "token: String cached for process life with no zeroize" in
    /// `docs/review-2026-05-05-findings.md`. The renewal/TTL gap is left
    /// as a documented follow-up — Vault tokens with finite TTL still
    /// fail at expiry; refresh logic requires plumbing through the auth
    /// method (Kubernetes JWT path / AppRole secret_id / explicit token).
    token: Arc<Zeroizing<String>>,
}

impl Clone for VaultTransitKms {
    fn clone(&self) -> Self {
        Self {
            sync_client: Arc::clone(&self.sync_client),
            async_client: self.async_client.clone(),
            encrypt_url: self.encrypt_url.clone(),
            decrypt_url: self.decrypt_url.clone(),
            token: Arc::clone(&self.token),
        }
    }
}

#[derive(Serialize)]
struct EncryptRequest<'req> {
    plaintext: &'req str,
}

#[derive(Serialize)]
struct DecryptRequest<'req> {
    ciphertext: &'req str,
}

#[derive(Serialize)]
struct KubernetesLogin<'req> {
    role: &'req str,
    jwt: &'req str,
}

#[derive(Serialize)]
struct AppRoleLogin<'req> {
    role_id: &'req str,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_id: Option<&'req str>,
}

#[derive(Deserialize)]
struct VaultResponse<T> {
    data: Option<T>,
    errors: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct EncryptData {
    ciphertext: String,
}

#[derive(Deserialize)]
struct DecryptData {
    plaintext: String,
}

/// Vault auth response (shared across auth methods).
#[derive(Deserialize)]
struct AuthResponse {
    auth: Option<AuthData>,
    errors: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct AuthData {
    client_token: String,
}

/// Truncate a body snippet for inclusion in error logs. Vault server
/// errors can be small JSON or large HTML reverse-proxy pages; truncating
/// keeps error messages within a reasonable size for log aggregators.
fn truncate_for_log(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        // Don't slice in the middle of a UTF-8 codepoint.
        let cut = s
            .char_indices()
            .map(|(i, _)| i)
            .take_while(|&i| i <= max)
            .last()
            .unwrap_or(0);
        format!("{}…", &s[..cut])
    }
}

impl VaultTransitKms {
    /// Build Transit API URLs from components.
    fn build_urls(vault_addr: &str, transit_mount: &str, key_name: &str) -> (String, String) {
        let base = vault_addr.trim_end_matches('/');
        let mount = transit_mount.trim_matches('/');
        let encrypt_url = format!("{base}/v1/{mount}/encrypt/{key_name}");
        let decrypt_url = format!("{base}/v1/{mount}/decrypt/{key_name}");
        (encrypt_url, decrypt_url)
    }

    fn tls_paths_from_env() -> Option<(String, String)> {
        match (
            std::env::var("VAULT_CLIENT_CERT"),
            std::env::var("VAULT_CLIENT_KEY"),
        ) {
            (Ok(cert_path), Ok(key_path)) => Some((cert_path, key_path)),
            _ => None,
        }
    }

    fn load_tls_identity_pem(
        paths: Option<(String, String)>,
    ) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
        let Some((cert_path, key_path)) = paths else {
            return Ok(None);
        };
        let cert_pem = std::fs::read(&cert_path)
            .map_err(|e| anyhow::anyhow!("failed to read VAULT_CLIENT_CERT at {cert_path}: {e}"))?;
        // Scrub both the private-key bytes and the combined PEM on drop.
        let key_pem =
            Zeroizing::new(std::fs::read(&key_path).map_err(|e| {
                anyhow::anyhow!("failed to read VAULT_CLIENT_KEY at {key_path}: {e}")
            })?);
        let mut combined = Zeroizing::new(cert_pem);
        combined.extend_from_slice(&key_pem);
        Ok(Some(combined))
    }

    fn build_async_client(identity_pem: Option<&[u8]>) -> anyhow::Result<reqwest::Client> {
        let mut builder = reqwest::Client::builder().use_rustls_tls();
        if let Some(pem) = identity_pem {
            let identity = reqwest::Identity::from_pem(pem)
                .map_err(|e| anyhow::anyhow!("invalid TLS client cert/key: {e}"))?;
            builder = builder.identity(identity);
        }
        builder
            .build()
            .map_err(|e| anyhow::anyhow!("failed to build Vault async HTTP client: {e}"))
    }

    /// Resolve a Vault token using the constructor's authentication snapshot.
    fn resolve_token_sync(
        client: &reqwest::blocking::Client,
        vault_addr: &str,
        auth: &VaultAuth,
    ) -> anyhow::Result<String> {
        let base = vault_addr.trim_end_matches('/');
        match auth {
            VaultAuth::Token(token) => Ok(token.as_str().to_owned()),
            VaultAuth::Kubernetes {
                role,
                jwt_path,
                mount,
            } => {
                let role = role.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("VAULT_AUTH_ROLE required for Vault Kubernetes auth")
                })?;
                let jwt = Zeroizing::new(std::fs::read_to_string(jwt_path).map_err(|e| {
                    anyhow::anyhow!(
                        "failed to read Kubernetes service account token at {jwt_path}: {e}"
                    )
                })?);
                let url = format!("{base}/v1/auth/{mount}/login");
                let resp: AuthResponse = client
                    .post(&url)
                    .json(&KubernetesLogin {
                        role,
                        jwt: jwt.trim(),
                    })
                    .send()
                    .map_err(|e| anyhow::anyhow!("Vault Kubernetes auth failed: {e}"))?
                    .json()
                    .map_err(|e| anyhow::anyhow!("Vault Kubernetes auth: invalid response: {e}"))?;
                Self::extract_token(resp, "kubernetes")
            }
            VaultAuth::AppRole {
                role_id,
                secret_id,
                mount,
            } => {
                let role_id = role_id.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("VAULT_APPROLE_ROLE_ID required for Vault AppRole auth")
                })?;
                let url = format!("{base}/v1/auth/{mount}/login");
                let body = AppRoleLogin {
                    role_id,
                    secret_id: (!secret_id.is_empty()).then_some(secret_id.as_str()),
                };
                let resp: AuthResponse = client
                    .post(&url)
                    .json(&body)
                    .send()
                    .map_err(|e| anyhow::anyhow!("Vault AppRole auth failed: {e}"))?
                    .json()
                    .map_err(|e| anyhow::anyhow!("Vault AppRole auth: invalid response: {e}"))?;
                Self::extract_token(resp, "approle")
            }
            VaultAuth::Cert { mount } => {
                let url = format!("{base}/v1/auth/{mount}/login");
                let resp: AuthResponse = client
                    .post(&url)
                    .send()
                    .map_err(|e| anyhow::anyhow!("Vault TLS cert auth failed: {e}"))?
                    .json()
                    .map_err(|e| anyhow::anyhow!("Vault TLS cert auth: invalid response: {e}"))?;
                Self::extract_token(resp, "cert")
            }
            VaultAuth::Missing => Err(anyhow::anyhow!(
                "Vault authentication required: set VAULT_TOKEN, or VAULT_AUTH_METHOD \
                 (kubernetes, approle, cert) with the appropriate credentials"
            )),
            VaultAuth::Unsupported(method) => Err(anyhow::anyhow!(
                "unsupported VAULT_AUTH_METHOD '{method}': expected kubernetes, approle, or cert"
            )),
        }
    }

    /// Async token resolution keeps file I/O off the caller's executor.
    async fn resolve_token_async(
        client: &reqwest::Client,
        vault_addr: &str,
        auth: &VaultAuth,
    ) -> anyhow::Result<String> {
        let base = vault_addr.trim_end_matches('/');
        match auth {
            VaultAuth::Token(token) => Ok(token.as_str().to_owned()),
            VaultAuth::Kubernetes {
                role,
                jwt_path,
                mount,
            } => {
                let role = role.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("VAULT_AUTH_ROLE required for Vault Kubernetes auth")
                })?;
                let path = jwt_path.clone();
                let jwt = offload_vault_setup("token-read", move || {
                    std::fs::read_to_string(&path)
                        .map(Zeroizing::new)
                        .map_err(|e| {
                            anyhow::anyhow!(
                                "failed to read Kubernetes service account token at {path}: {e}"
                            )
                        })
                })
                .await?;
                let url = format!("{base}/v1/auth/{mount}/login");
                let resp: AuthResponse = client
                    .post(&url)
                    .json(&KubernetesLogin {
                        role,
                        jwt: jwt.trim(),
                    })
                    .send()
                    .await
                    .map_err(|e| anyhow::anyhow!("Vault Kubernetes auth failed: {e}"))?
                    .json()
                    .await
                    .map_err(|e| anyhow::anyhow!("Vault Kubernetes auth: invalid response: {e}"))?;
                Self::extract_token(resp, "kubernetes")
            }
            VaultAuth::AppRole {
                role_id,
                secret_id,
                mount,
            } => {
                let role_id = role_id.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("VAULT_APPROLE_ROLE_ID required for Vault AppRole auth")
                })?;
                let url = format!("{base}/v1/auth/{mount}/login");
                let body = AppRoleLogin {
                    role_id,
                    secret_id: (!secret_id.is_empty()).then_some(secret_id.as_str()),
                };
                let resp: AuthResponse = client
                    .post(&url)
                    .json(&body)
                    .send()
                    .await
                    .map_err(|e| anyhow::anyhow!("Vault AppRole auth failed: {e}"))?
                    .json()
                    .await
                    .map_err(|e| anyhow::anyhow!("Vault AppRole auth: invalid response: {e}"))?;
                Self::extract_token(resp, "approle")
            }
            VaultAuth::Cert { mount } => {
                let url = format!("{base}/v1/auth/{mount}/login");
                let resp: AuthResponse = client
                    .post(&url)
                    .send()
                    .await
                    .map_err(|e| anyhow::anyhow!("Vault TLS cert auth failed: {e}"))?
                    .json()
                    .await
                    .map_err(|e| anyhow::anyhow!("Vault TLS cert auth: invalid response: {e}"))?;
                Self::extract_token(resp, "cert")
            }
            VaultAuth::Missing => Err(anyhow::anyhow!(
                "Vault authentication required: set VAULT_TOKEN, or VAULT_AUTH_METHOD \
                 (kubernetes, approle, cert) with the appropriate credentials"
            )),
            VaultAuth::Unsupported(method) => Err(anyhow::anyhow!(
                "unsupported VAULT_AUTH_METHOD '{method}': expected kubernetes, approle, or cert"
            )),
        }
    }

    fn extract_token(resp: AuthResponse, method: &str) -> anyhow::Result<String> {
        if let Some(errs) = resp.errors {
            if !errs.is_empty() {
                return Err(anyhow::anyhow!(
                    "Vault {method} auth failed: {}",
                    errs.join("; ")
                ));
            }
        }
        resp.auth
            .map(|a| a.client_token)
            .ok_or_else(|| anyhow::anyhow!("Vault {method} auth returned no token"))
    }

    /// Sync constructor. Authenticates with Vault and creates HTTP clients.
    ///
    /// Token is resolved from: `VAULT_TOKEN` env var, or `VAULT_AUTH_METHOD`
    /// (kubernetes, approle, cert) with the appropriate credentials.
    pub fn new(
        vault_addr: impl Into<String>,
        key_name: impl AsRef<str>,
        transit_mount: Option<&str>,
    ) -> anyhow::Result<Self> {
        let addr = vault_addr.into();
        let mount = transit_mount.unwrap_or("transit");
        let (encrypt_url, decrypt_url) = Self::build_urls(&addr, mount, key_name.as_ref());
        let auth = VaultAuth::from_env();
        let identity_pem = Self::load_tls_identity_pem(Self::tls_paths_from_env())?;
        let async_client =
            Self::build_async_client(identity_pem.as_ref().map(|pem| pem.as_slice()))?;
        let sync_client = Arc::new(SyncVaultClient::new(identity_pem));
        let token = Self::resolve_token_sync(sync_client.client()?, &addr, &auth)?;
        Ok(Self {
            sync_client,
            async_client,
            encrypt_url,
            decrypt_url,
            token: Arc::new(Zeroizing::new(token)),
        })
    }

    /// Async constructor. Authenticates with Vault without blocking the executor.
    ///
    /// The blocking HTTP client is created on first use of a synchronous KMS
    /// operation; an error building that client is returned by that operation.
    /// Synchronous operations must be called from a blocking context. Setup work
    /// uses a bounded worker limit; cancellation cannot interrupt an OS read
    /// already in progress, and later setup waits asynchronously for a slot.
    pub async fn new_async(
        vault_addr: impl Into<String>,
        key_name: impl AsRef<str>,
        transit_mount: Option<&str>,
    ) -> anyhow::Result<Self> {
        let addr = vault_addr.into();
        let mount = transit_mount.unwrap_or("transit");
        let (encrypt_url, decrypt_url) = Self::build_urls(&addr, mount, key_name.as_ref());
        let auth = VaultAuth::from_env();
        let tls_paths = Self::tls_paths_from_env();
        let (identity_pem, async_client) = offload_vault_setup("client-setup", move || {
            let identity_pem = Self::load_tls_identity_pem(tls_paths)?;
            let client = Self::build_async_client(identity_pem.as_ref().map(|pem| pem.as_slice()))?;
            Ok((identity_pem, client))
        })
        .await?;
        let token = Self::resolve_token_async(&async_client, &addr, &auth).await?;
        Ok(Self {
            sync_client: Arc::new(SyncVaultClient::new(identity_pem)),
            async_client,
            encrypt_url,
            decrypt_url,
            token: Arc::new(Zeroizing::new(token)),
        })
    }

    /// Check a Vault response for errors and return a descriptive message.
    fn check_vault_errors(errors: Option<Vec<String>>, operation: &str) -> anyhow::Result<()> {
        if let Some(errs) = errors {
            if !errs.is_empty() {
                return Err(anyhow::anyhow!(
                    "Vault Transit {operation} failed: {}",
                    errs.join("; ")
                ));
            }
        }
        Ok(())
    }

    fn encode_plaintext_for_vault(key_bytes: &[u8]) -> Zeroizing<String> {
        Zeroizing::new(BASE64.encode(key_bytes))
    }

    fn decode_plaintext_from_vault(plaintext: String) -> anyhow::Result<Vec<u8>> {
        let plaintext = Zeroizing::new(plaintext);
        BASE64
            .decode(plaintext.as_bytes())
            .map_err(|e| anyhow::anyhow!("Vault Transit decrypt: invalid base64 in plaintext: {e}"))
    }

    // --- sync helpers ---

    fn encrypt_key_sync(&self, key_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
        let encoded = Self::encode_plaintext_for_vault(key_bytes);
        let body = EncryptRequest {
            plaintext: &encoded,
        };
        let resp = self
            .sync_client
            .client()?
            .post(&self.encrypt_url)
            .header("X-Vault-Token", self.token.as_str())
            .json(&body)
            .send()
            .map_err(|e| {
                // `warn!` rather than `error!` because the error chain is
                // also propagated to the caller via the returned anyhow.
                // Transient Vault hiccups would otherwise spam `error!`
                // and trip on-call paging despite the application having
                // a chance to handle/retry. T-finding "Vault transit logs
                // full reqwest chain at error!" in
                // `docs/review-2026-05-05-findings.md`.
                log::warn!("VaultTransitKms encrypt HTTP error: {e:#}");
                anyhow::anyhow!("Vault Transit encrypt request failed: {e}")
            })?;
        let status = resp.status();
        if !status.is_success() {
            let snippet = resp.text().unwrap_or_default();
            let snippet = truncate_for_log(&snippet, 256);
            anyhow::bail!("Vault Transit encrypt: HTTP {status} (body: {snippet})");
        }
        let vault_resp: VaultResponse<EncryptData> = resp.json().map_err(|e| {
            anyhow::anyhow!(
                "Vault Transit encrypt: failed to parse response (status {status}): {e}"
            )
        })?;
        Self::check_vault_errors(vault_resp.errors, "encrypt")?;
        let data = vault_resp
            .data
            .ok_or_else(|| anyhow::anyhow!("Vault Transit encrypt returned no data"))?;
        Ok(data.ciphertext.into_bytes())
    }

    fn decrypt_key_sync(&self, blob: &[u8]) -> anyhow::Result<Vec<u8>> {
        let ciphertext = std::str::from_utf8(blob)
            .map_err(|e| anyhow::anyhow!("Vault Transit decrypt: blob is not valid UTF-8: {e}"))?;
        // Vault transit ciphertexts are versioned with a `vault:v<n>:` prefix.
        // Reject anything else early — a corrupted or truncated metastore
        // value otherwise round-trips into Vault and produces a confusing
        // server-side error. T-finding "no validation of `vault:v` prefix"
        // in `docs/review-2026-05-05-findings.md`.
        if !ciphertext.starts_with("vault:v") {
            anyhow::bail!(
                "Vault Transit decrypt: ciphertext does not start with the expected \
                 `vault:v<n>:` version prefix (got {} bytes)",
                ciphertext.len()
            );
        }
        let body = DecryptRequest { ciphertext };
        let resp = self
            .sync_client
            .client()?
            .post(&self.decrypt_url)
            .header("X-Vault-Token", self.token.as_str())
            .json(&body)
            .send()
            .map_err(|e| {
                // See the matching note in encrypt — `warn!` because the
                // error is also returned to the caller.
                log::warn!("VaultTransitKms decrypt HTTP error: {e:#}");
                anyhow::anyhow!("Vault Transit decrypt request failed: {e}")
            })?;
        // Check the HTTP status *before* parsing JSON. A 5xx with an HTML
        // body (or a 401/403 reverse-proxy challenge page) would otherwise
        // surface as an opaque "JSON parse failed" error and mask the real
        // status. T-finding "never inspects resp.status() before .json()"
        // in `docs/review-2026-05-05-findings.md`.
        let status = resp.status();
        if !status.is_success() {
            let snippet = resp.text().unwrap_or_default();
            let snippet = truncate_for_log(&snippet, 256);
            anyhow::bail!("Vault Transit decrypt: HTTP {status} (body: {snippet})");
        }
        let vault_resp: VaultResponse<DecryptData> = resp.json().map_err(|e| {
            anyhow::anyhow!(
                "Vault Transit decrypt: failed to parse response (status {status}): {e}"
            )
        })?;
        Self::check_vault_errors(vault_resp.errors, "decrypt")?;
        let data = vault_resp
            .data
            .ok_or_else(|| anyhow::anyhow!("Vault Transit decrypt returned no data"))?;
        Self::decode_plaintext_from_vault(data.plaintext)
    }

    // --- async helpers ---

    async fn encrypt_key_impl(&self, key_bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
        let encoded = Self::encode_plaintext_for_vault(key_bytes);
        let body = EncryptRequest {
            plaintext: &encoded,
        };
        let resp = self
            .async_client
            .post(&self.encrypt_url)
            .header("X-Vault-Token", self.token.as_str())
            .json(&body)
            .send()
            .await
            .map_err(|e| {
                log::warn!("VaultTransitKms encrypt HTTP error: {e:#}");
                anyhow::anyhow!("Vault Transit encrypt request failed: {e}")
            })?;
        let status = resp.status();
        if !status.is_success() {
            let snippet = resp.text().await.unwrap_or_default();
            let snippet = truncate_for_log(&snippet, 256);
            anyhow::bail!("Vault Transit encrypt: HTTP {status} (body: {snippet})");
        }
        let vault_resp: VaultResponse<EncryptData> = resp.json().await.map_err(|e| {
            anyhow::anyhow!(
                "Vault Transit encrypt: failed to parse response (status {status}): {e}"
            )
        })?;
        Self::check_vault_errors(vault_resp.errors, "encrypt")?;
        let data = vault_resp
            .data
            .ok_or_else(|| anyhow::anyhow!("Vault Transit encrypt returned no data"))?;
        Ok(data.ciphertext.into_bytes())
    }

    async fn decrypt_key_impl(&self, blob: &[u8]) -> anyhow::Result<Vec<u8>> {
        let ciphertext = std::str::from_utf8(blob)
            .map_err(|e| anyhow::anyhow!("Vault Transit decrypt: blob is not valid UTF-8: {e}"))?;
        if !ciphertext.starts_with("vault:v") {
            anyhow::bail!(
                "Vault Transit decrypt: ciphertext does not start with the expected \
                 `vault:v<n>:` version prefix (got {} bytes)",
                ciphertext.len()
            );
        }
        let body = DecryptRequest { ciphertext };
        let resp = self
            .async_client
            .post(&self.decrypt_url)
            .header("X-Vault-Token", self.token.as_str())
            .json(&body)
            .send()
            .await
            .map_err(|e| {
                // See the matching note in encrypt — `warn!` because the
                // error is also returned to the caller.
                log::warn!("VaultTransitKms decrypt HTTP error: {e:#}");
                anyhow::anyhow!("Vault Transit decrypt request failed: {e}")
            })?;
        let status = resp.status();
        if !status.is_success() {
            let snippet = resp.text().await.unwrap_or_default();
            let snippet = truncate_for_log(&snippet, 256);
            anyhow::bail!("Vault Transit decrypt: HTTP {status} (body: {snippet})");
        }
        let vault_resp: VaultResponse<DecryptData> = resp.json().await.map_err(|e| {
            anyhow::anyhow!(
                "Vault Transit decrypt: failed to parse response (status {status}): {e}"
            )
        })?;
        Self::check_vault_errors(vault_resp.errors, "decrypt")?;
        let data = vault_resp
            .data
            .ok_or_else(|| anyhow::anyhow!("Vault Transit decrypt returned no data"))?;
        Self::decode_plaintext_from_vault(data.plaintext)
    }
}

#[async_trait]
impl KeyManagementService for VaultTransitKms {
    fn encrypt_key(&self, _ctx: &(), key_bytes: &[u8]) -> Result<Vec<u8>, anyhow::Error> {
        self.encrypt_key_sync(key_bytes)
    }

    fn decrypt_key(&self, _ctx: &(), blob: &[u8]) -> Result<Vec<u8>, anyhow::Error> {
        self.decrypt_key_sync(blob)
    }

    async fn encrypt_key_async(
        &self,
        _ctx: &(),
        key_bytes: &[u8],
    ) -> Result<Vec<u8>, anyhow::Error> {
        self.encrypt_key_impl(key_bytes).await
    }

    async fn decrypt_key_async(&self, _ctx: &(), blob: &[u8]) -> Result<Vec<u8>, anyhow::Error> {
        self.decrypt_key_impl(blob).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_setup_does_not_hold_tokio_runtime_shutdown() {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (stopped_tx, stopped_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("create runtime");
            runtime.block_on(async move {
                let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                let task = tokio::spawn(offload_vault_setup("test", move || {
                    let _ = started_tx.send(());
                    let _ = ready_tx.send(());
                    // Simulate a filesystem operation that cannot be cancelled.
                    let _ = release_rx.recv();
                    Ok(())
                }));
                ready_rx.await.expect("setup worker started");
                task.abort();
                assert!(task.await.expect_err("task cancelled").is_cancelled());
            });
            drop(runtime);
            let _ = stopped_tx.send(());
        });

        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("setup worker must start");
        let stopped = stopped_rx.recv_timeout(std::time::Duration::from_secs(5));
        // Release the setup worker even if the runtime failed to stop in time.
        drop(release_tx);
        worker.join().expect("runtime thread");
        assert!(stopped.is_ok(), "cancelled setup blocked runtime shutdown");
    }

    #[test]
    fn cancelled_setup_keeps_worker_slot_until_read_finishes() {
        let (finished_tx, finished_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let slots = Arc::new(tokio::sync::Semaphore::new(1));
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("create runtime");
            runtime.block_on(async {
                let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                let (release_tx, release_rx) = mpsc::channel::<()>();
                let first = tokio::spawn(offload_vault_setup_with_slots(
                    Arc::clone(&slots),
                    "test-first",
                    move || {
                        let _ = ready_tx.send(());
                        let _ = release_rx.recv();
                        Ok(())
                    },
                ));
                ready_rx.await.expect("first worker started");
                first.abort();
                assert!(first
                    .await
                    .expect_err("first task cancelled")
                    .is_cancelled());
                assert_eq!(slots.available_permits(), 0);

                let (second_tx, mut second_rx) = tokio::sync::oneshot::channel();
                let second = tokio::spawn(offload_vault_setup_with_slots(
                    Arc::clone(&slots),
                    "test-second",
                    move || {
                        let _ = second_tx.send(());
                        Ok(())
                    },
                ));
                tokio::task::yield_now().await;
                assert!(matches!(
                    second_rx.try_recv(),
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                ));
                drop(release_tx);
                second.await.expect("second task").expect("second worker");
                second_rx
                    .await
                    .expect("second worker started after release");
            });
            let _ = finished_tx.send(());
        });
        // This watchdog is independent of the runtime under test.
        finished_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("worker-slot test completed without blocking the runtime");
        worker.join().expect("runtime thread");
    }

    #[test]
    fn vault_plaintext_request_encoding_round_trips() {
        let encoded = VaultTransitKms::encode_plaintext_for_vault(b"0123456789abcdef");
        assert_eq!(&*encoded, "MDEyMzQ1Njc4OWFiY2RlZg==");
        let decoded = VaultTransitKms::decode_plaintext_from_vault(encoded.to_string())
            .expect("encoded plaintext must decode");
        assert_eq!(decoded, b"0123456789abcdef");
    }

    #[test]
    fn vault_plaintext_decode_rejects_invalid_base64() {
        let err = VaultTransitKms::decode_plaintext_from_vault("not base64".to_string())
            .expect_err("invalid base64 must fail");
        assert!(
            err.to_string().contains("invalid base64"),
            "unexpected error: {err}"
        );
    }
}
