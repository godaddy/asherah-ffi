//! Docker-free lifecycle coverage for the public Vault Transit KMS API.
#![cfg(feature = "vault")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Barrier, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use asherah::kms_vault_transit::VaultTransitKms;
use asherah::traits::KeyManagementService;

const CHILD: &str = "ASHERAH_VAULT_LIFECYCLE_CHILD";
const TOKEN: &str = "lifecycle-test-token";
const KEY: &[u8] = b"lifecycle-test";
const CIPHERTEXT: &[u8] = b"vault:v1:lifecycle-test";

// Public, test-only identity: used to verify client configuration is retained,
// never to authenticate a real connection. Its expiry is irrelevant to parsing.
const TEST_CERT: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBZDCCAQqgAwIBAgIJAJKZJf7mfGV5MAoGCCqGSM49BAMCMBwxGjAYBgNVBAMM\n\
EUFzaGVyYWggVGVzdCBPbmx5MB4XDTI2MTIyMzE1NDk0M1oXDTI2MTIyNTE1NDk0\n\
M1owHDEaMBgGA1UEAwwRQXNoZXJhaCBUZXN0IE9ubHkwWTATBgcqhkjOPQIBBggq\n\
hkjOPQMBBwNCAASs6TK+6uDmG50cZSdWwvTgoFUqqM9MJIYeYtYm2+5bzcKw3jyJ\n\
6rn7ltOZFnPT1vd4XdEflw4CzbUMmZx8GMyDozUwMzAMBgNVHRMBAf8EAjAAMA4G\n\
A1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAKBggqhkjOPQQDAgNI\n\
ADBFAiAIz/5hfBZsA45dXIQyDI3MmHuB98UnbJOEhbF2mj/KeAIhAJnOx3LVdZ+2\n\
pWGep44p5ITZPD43QdjE2q60Fr7oZPYj\n\
-----END CERTIFICATE-----\n";
const TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgVhrGptin66l34ste\n\
SppjYunH2PbQDuZCsrz6M9oGCyWhRANCAASs6TK+6uDmG50cZSdWwvTgoFUqqM9M\n\
JIYeYtYm2+5bzcKw3jyJ6rn7ltOZFnPT1vd4XdEflw4CzbUMmZx8GMyD\n\
-----END PRIVATE KEY-----\n";

struct TempFile(PathBuf);

impl TempFile {
    fn new(name: &str, contents: &[u8]) -> Self {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "asherah-vault-test-{}-{unique}-{name}",
            std::process::id()
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path).expect("create test fixture");
        file.write_all(contents).expect("write test fixture");
        Self(path)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        drop(std::fs::remove_file(&self.0));
    }
}

// Each case runs in a separate process. This isolates VAULT_* without mutating
// the test runner's environment, and provides a watchdog even if a Tokio worker
// or a destructor deadlocks. The subprocess is reaped on timeout.
fn isolated(name: &str, approle: bool, case: impl FnOnce()) {
    if std::env::var_os(CHILD).is_some() {
        case();
        return;
    }
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", name, "--nocapture"]);
    command.env(CHILD, "1");
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("VAULT_") {
            command.env_remove(key);
        }
    }
    // Never send even test credentials to a configured proxy.
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        command.env_remove(key);
    }
    command.env("NO_PROXY", "127.0.0.1");
    command.env("no_proxy", "127.0.0.1");
    if approle {
        command.env("VAULT_AUTH_METHOD", "approle");
        command.env("VAULT_APPROLE_ROLE_ID", "test-role");
        command.env("VAULT_APPROLE_SECRET_ID", "test-secret");
    } else {
        command.env("VAULT_TOKEN", TOKEN);
    }
    let mut child = command
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "isolated case {name} failed: {status}");
            return;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("isolated case {name} exceeded watchdog deadline");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

#[derive(Clone, Copy)]
enum Login {
    Success,
    SuccessWithoutSecret,
    Failure,
    Hold,
}

struct Stub {
    url: String,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<String>>>,
    thread: Option<JoinHandle<()>>,
    login_seen: mpsc::Receiver<()>,
    release_login: mpsc::Sender<()>,
}

impl Stub {
    fn start(login: Login) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (seen_tx, login_seen) = mpsc::channel();
        let (release_login, release_rx) = mpsc::channel();
        let thread = {
            let stop = Arc::clone(&stop);
            let requests = Arc::clone(&requests);
            thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => handle(stream, login, &requests, &seen_tx, &release_rx),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(e) => panic!("stub accept failed: {e}"),
                    }
                }
            })
        };
        Self {
            url,
            stop,
            requests,
            thread: Some(thread),
            login_seen,
            release_login,
        }
    }

    fn finish(mut self) -> Vec<String> {
        self.stop.store(true, Ordering::Release);
        self.thread.take().unwrap().join().expect("stub thread");
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.release_login.send(());
        if let Some(thread) = self.thread.take() {
            drop(thread.join());
        }
    }
}

fn handle(
    mut stream: TcpStream,
    login: Login,
    requests: &Mutex<Vec<String>>,
    seen: &mpsc::Sender<()>,
    release: &mpsc::Receiver<()>,
) {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut request = Vec::new();
    let mut buf = [0_u8; 4096];
    let (header_end, length) = loop {
        let n = stream.read(&mut buf).expect("read request headers");
        assert!(
            n > 0 && request.len() + n < 32_768,
            "incomplete or oversized request"
        );
        request.extend_from_slice(&buf[..n]);
        if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
            let end = pos + 4;
            let header = std::str::from_utf8(&request[..pos]).unwrap();
            let length = header
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            assert!(length < 16_384, "oversized body");
            break (end, length);
        }
    };
    while request.len() < header_end + length {
        let n = stream.read(&mut buf).expect("read request body");
        assert!(n > 0, "incomplete request body");
        request.extend_from_slice(&buf[..n]);
    }
    let header = std::str::from_utf8(&request[..header_end]).unwrap();
    let request_line = header.lines().next().unwrap();
    let path = request_line.split_whitespace().nth(1).unwrap();
    assert!(request_line.starts_with("POST "));
    let body: serde_json::Value = if length == 0 {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&request[header_end..header_end + length]).unwrap()
    };
    requests.lock().unwrap().push(path.to_string());
    let (status, response) = match path {
        "/v1/auth/cert/login" => {
            assert!(body.is_null());
            (
                "200 OK",
                r#"{"auth":{"client_token":"lifecycle-test-token"}}"#,
            )
        }
        "/v1/auth/kubernetes/login" | "/v1/auth/custom-k8s/login" => {
            assert_eq!(body["role"], "test-role");
            assert_eq!(body["jwt"], "test-jwt");
            (
                "200 OK",
                r#"{"auth":{"client_token":"lifecycle-test-token"}}"#,
            )
        }
        "/v1/auth/approle/login" => {
            assert_eq!(body["role_id"], "test-role");
            if matches!(login, Login::SuccessWithoutSecret) {
                assert!(body.get("secret_id").is_none());
            } else {
                assert_eq!(body["secret_id"], "test-secret");
            }
            match login {
                Login::Success | Login::SuccessWithoutSecret => (
                    "200 OK",
                    r#"{"auth":{"client_token":"lifecycle-test-token"}}"#,
                ),
                Login::Failure => ("403 Forbidden", r#"{"errors":["permission denied"]}"#),
                Login::Hold => {
                    seen.send(()).unwrap();
                    let _ = release.recv_timeout(Duration::from_secs(5));
                    return;
                }
            }
        }
        "/v1/transit/encrypt/test-key" | "/v1/transit/decrypt/test-key" => {
            assert!(
                header
                    .lines()
                    .any(|line| line.split_once(':').is_some_and(|(k, v)| k
                        .eq_ignore_ascii_case("x-vault-token")
                        && v.trim() == TOKEN)),
                "missing test token"
            );
            if path.contains("/encrypt/") {
                assert_eq!(body["plaintext"], "bGlmZWN5Y2xlLXRlc3Q=");
                (
                    "200 OK",
                    r#"{"data":{"ciphertext":"vault:v1:lifecycle-test"}}"#,
                )
            } else {
                assert_eq!(body["ciphertext"], "vault:v1:lifecycle-test");
                ("200 OK", r#"{"data":{"plaintext":"bGlmZWN5Y2xlLXRlc3Q="}}"#)
            }
        }
        _ => panic!("unexpected stub path"),
    };
    let wire = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len());
    stream.write_all(wire.as_bytes()).expect("write response");
}

async fn async_roundtrip(kms: &VaultTransitKms) {
    let encrypted = kms.encrypt_key_async(&(), KEY).await.unwrap();
    assert_eq!(encrypted, CIPHERTEXT);
    assert_eq!(kms.decrypt_key_async(&(), &encrypted).await.unwrap(), KEY);
}

fn sync_roundtrip(kms: &VaultTransitKms) {
    let encrypted = kms.encrypt_key(&(), KEY).unwrap();
    assert_eq!(encrypted, CIPHERTEXT);
    assert_eq!(kms.decrypt_key(&(), &encrypted).unwrap(), KEY);
}

fn assert_roundtrips(paths: &[String], count: usize) {
    assert_eq!(
        paths
            .iter()
            .filter(|p| p.ends_with("/encrypt/test-key"))
            .count(),
        count
    );
    assert_eq!(
        paths
            .iter()
            .filter(|p| p.ends_with("/decrypt/test-key"))
            .count(),
        count
    );
}

fn runtime(multi: bool) -> tokio::runtime::Runtime {
    if multi {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }
}

fn async_construct_and_drop(multi: bool) {
    let stub = Stub::start(Login::Success);
    let url = stub.url.clone();
    runtime(multi).block_on(async {
        let operation = async move {
            let kms = VaultTransitKms::new_async(&url, "test-key", None)
                .await
                .unwrap();
            let last = kms.clone();
            drop(kms);
            async_roundtrip(&last).await;
            // The final clone is deliberately dropped inside the runtime.
            drop(last);
        };
        if multi {
            tokio::spawn(operation).await.unwrap();
        } else {
            operation.await;
        }
    });
    assert_roundtrips(&stub.finish(), 1);
}

#[test]
fn async_current_thread_construction_and_final_drop() {
    isolated(
        "async_current_thread_construction_and_final_drop",
        false,
        || async_construct_and_drop(false),
    );
}

#[test]
fn async_multi_thread_construction_and_final_drop() {
    isolated(
        "async_multi_thread_construction_and_final_drop",
        false,
        || async_construct_and_drop(true),
    );
}

#[test]
fn sync_constructed_used_async() {
    isolated("sync_constructed_used_async", false, || {
        let stub = Stub::start(Login::Success);
        let kms = VaultTransitKms::new(&stub.url, "test-key", None).unwrap();
        runtime(false).block_on(async {
            async_roundtrip(&kms).await;
            drop(kms);
        });
        assert_roundtrips(&stub.finish(), 1);
    });
}

#[test]
fn async_constructed_used_sync_off_worker() {
    isolated("async_constructed_used_sync_off_worker", false, || {
        let stub = Stub::start(Login::Success);
        runtime(true).block_on(async {
            let kms = VaultTransitKms::new_async(&stub.url, "test-key", None)
                .await
                .unwrap();
            tokio::task::spawn_blocking(move || sync_roundtrip(&kms))
                .await
                .unwrap();
        });
        assert_roundtrips(&stub.finish(), 1);
    });
}

#[test]
fn sync_used_client_last_drop_on_async_worker() {
    isolated("sync_used_client_last_drop_on_async_worker", false, || {
        let stub = Stub::start(Login::Success);
        runtime(true).block_on(async {
            let kms = VaultTransitKms::new_async(&stub.url, "test-key", None)
                .await
                .unwrap();
            let sync_kms = kms.clone();
            tokio::task::spawn_blocking(move || sync_roundtrip(&sync_kms))
                .await
                .unwrap();
            // The blocking client has been initialized, and this is its last
            // KMS owner. Its cleanup must not join on this async worker.
            drop(kms);
        });
        assert_roundtrips(&stub.finish(), 1);
    });
}

#[test]
fn concurrent_first_sync_use() {
    isolated("concurrent_first_sync_use", false, || {
        let stub = Stub::start(Login::Success);
        let kms = runtime(false).block_on(async {
            VaultTransitKms::new_async(&stub.url, "test-key", None)
                .await
                .unwrap()
        });
        let barrier = Arc::new(Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let kms = kms.clone();
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    sync_roundtrip(&kms);
                })
            })
            .collect();
        drop(kms);
        for thread in threads {
            thread.join().unwrap();
        }
        assert_roundtrips(&stub.finish(), 8);
    });
}

#[test]
fn approle_async_success_and_sync_use() {
    isolated("approle_async_success_and_sync_use", true, || {
        let stub = Stub::start(Login::Success);
        runtime(true).block_on(async {
            let kms = VaultTransitKms::new_async(&stub.url, "test-key", None)
                .await
                .unwrap();
            async_roundtrip(&kms).await;
            tokio::task::spawn_blocking(move || sync_roundtrip(&kms))
                .await
                .unwrap();
        });
        let paths = stub.finish();
        assert_eq!(
            paths
                .iter()
                .filter(|p| p.as_str() == "/v1/auth/approle/login")
                .count(),
            1
        );
        assert_roundtrips(&paths, 2);
    });
}

#[test]
fn approle_sync_success() {
    isolated("approle_sync_success", true, || {
        let stub = Stub::start(Login::Success);
        let kms = VaultTransitKms::new(&stub.url, "test-key", None).unwrap();
        sync_roundtrip(&kms);
        drop(kms);
        let paths = stub.finish();
        assert_eq!(
            paths
                .iter()
                .filter(|p| p.as_str() == "/v1/auth/approle/login")
                .count(),
            1
        );
        assert_roundtrips(&paths, 1);
    });
}

#[test]
fn approle_async_auth_failure() {
    isolated("approle_async_auth_failure", true, || {
        let stub = Stub::start(Login::Failure);
        runtime(false).block_on(async {
            assert!(VaultTransitKms::new_async(&stub.url, "test-key", None)
                .await
                .is_err());
        });
        assert_eq!(stub.finish(), ["/v1/auth/approle/login"]);
    });
}

#[test]
fn explicit_token_takes_precedence_over_approle() {
    isolated("explicit_token_takes_precedence_over_approle", true, || {
        std::env::set_var("VAULT_TOKEN", TOKEN);
        let stub = Stub::start(Login::Success);
        runtime(false).block_on(async {
            let kms = VaultTransitKms::new_async(&stub.url, "test-key", None)
                .await
                .unwrap();
            async_roundtrip(&kms).await;
        });
        let paths = stub.finish();
        assert_eq!(paths.len(), 2, "token auth must not call AppRole login");
        assert_roundtrips(&paths, 1);
    });
}

#[test]
fn approle_async_omits_missing_secret() {
    isolated("approle_async_omits_missing_secret", true, || {
        std::env::remove_var("VAULT_APPROLE_SECRET_ID");
        let stub = Stub::start(Login::SuccessWithoutSecret);
        runtime(false).block_on(async {
            let kms = VaultTransitKms::new_async(&stub.url, "test-key", None)
                .await
                .unwrap();
            async_roundtrip(&kms).await;
        });
        let paths = stub.finish();
        assert_eq!(paths[0], "/v1/auth/approle/login");
        assert_roundtrips(&paths, 1);
    });
}

#[test]
fn kubernetes_async_reads_token_and_custom_mount() {
    isolated(
        "kubernetes_async_reads_token_and_custom_mount",
        false,
        || {
            std::env::remove_var("VAULT_TOKEN");
            std::env::set_var("VAULT_AUTH_METHOD", "k8s");
            std::env::set_var("VAULT_AUTH_ROLE", "test-role");
            std::env::set_var("VAULT_AUTH_MOUNT", "custom-k8s");
            let token = TempFile::new("jwt", b"test-jwt\n");
            std::env::set_var("VAULT_K8S_TOKEN_PATH", &token.0);
            let stub = Stub::start(Login::Success);
            runtime(false).block_on(async {
                let kms = VaultTransitKms::new_async(&stub.url, "test-key", None)
                    .await
                    .unwrap();
                async_roundtrip(&kms).await;
            });
            let paths = stub.finish();
            assert_eq!(paths[0], "/v1/auth/custom-k8s/login");
            assert_roundtrips(&paths, 1);
        },
    );
}

#[test]
fn kubernetes_async_missing_token_file_returns_error() {
    isolated(
        "kubernetes_async_missing_token_file_returns_error",
        false,
        || {
            std::env::remove_var("VAULT_TOKEN");
            std::env::set_var("VAULT_AUTH_METHOD", "kubernetes");
            std::env::set_var("VAULT_AUTH_ROLE", "test-role");
            let token = TempFile::new("missing-jwt", b"test-jwt");
            std::fs::remove_file(&token.0).unwrap();
            std::env::set_var("VAULT_K8S_TOKEN_PATH", &token.0);
            runtime(false).block_on(async {
                let error = VaultTransitKms::new_async("http://127.0.0.1:1", "test-key", None)
                    .await
                    .err()
                    .expect("missing token file must fail");
                assert!(error
                    .to_string()
                    .contains("failed to read Kubernetes service account token"));
            });
        },
    );
}

#[test]
fn async_client_keeps_tls_snapshot_for_later_sync_use() {
    isolated(
        "async_client_keeps_tls_snapshot_for_later_sync_use",
        false,
        || {
            let cert = TempFile::new("client-cert.pem", TEST_CERT.as_bytes());
            let key = TempFile::new("client-key.pem", TEST_KEY.as_bytes());
            std::env::set_var("VAULT_CLIENT_CERT", &cert.0);
            std::env::set_var("VAULT_CLIENT_KEY", &key.0);
            let stub = Stub::start(Login::Success);
            runtime(true).block_on(async {
                let kms = VaultTransitKms::new_async(&stub.url, "test-key", None)
                    .await
                    .unwrap();
                std::fs::remove_file(&cert.0).unwrap();
                std::fs::remove_file(&key.0).unwrap();
                std::env::set_var("VAULT_TOKEN", "different-token");
                let sync_kms = kms.clone();
                tokio::task::spawn_blocking(move || sync_roundtrip(&sync_kms))
                    .await
                    .unwrap();
                async_roundtrip(&kms).await;
                drop(kms);
            });
            assert_roundtrips(&stub.finish(), 2);
        },
    );
}

#[test]
fn certificate_auth_login_paths_with_http_stub() {
    isolated("certificate_auth_login_paths_with_http_stub", false, || {
        // This verifies login flow and identity setup, not an mTLS handshake.
        std::env::remove_var("VAULT_TOKEN");
        std::env::set_var("VAULT_AUTH_METHOD", "cert");
        let cert = TempFile::new("client-cert.pem", TEST_CERT.as_bytes());
        let key = TempFile::new("client-key.pem", TEST_KEY.as_bytes());
        std::env::set_var("VAULT_CLIENT_CERT", &cert.0);
        std::env::set_var("VAULT_CLIENT_KEY", &key.0);
        let stub = Stub::start(Login::Success);
        let sync_kms = VaultTransitKms::new(&stub.url, "test-key", None).unwrap();
        sync_roundtrip(&sync_kms);
        drop(sync_kms);
        runtime(false).block_on(async {
            let async_kms = VaultTransitKms::new_async(&stub.url, "test-key", None)
                .await
                .unwrap();
            async_roundtrip(&async_kms).await;
        });
        let paths = stub.finish();
        assert_eq!(
            paths
                .iter()
                .filter(|p| p.as_str() == "/v1/auth/cert/login")
                .count(),
            2
        );
        assert_roundtrips(&paths, 2);
    });
}

#[test]
fn async_invalid_tls_files_return_error() {
    isolated("async_invalid_tls_files_return_error", false, || {
        let cert = TempFile::new("invalid-cert.pem", b"not a certificate");
        let key = TempFile::new("invalid-key.pem", b"not a key");
        std::env::set_var("VAULT_CLIENT_CERT", &cert.0);
        std::env::set_var("VAULT_CLIENT_KEY", &key.0);
        runtime(false).block_on(async {
            let error = VaultTransitKms::new_async("http://127.0.0.1:1", "test-key", None)
                .await
                .err()
                .expect("invalid identity must fail");
            assert!(error.to_string().contains("invalid TLS client cert/key"));
        });
    });
}

#[test]
fn approle_async_auth_cancellation() {
    isolated("approle_async_auth_cancellation", true, || {
        let stub = Stub::start(Login::Hold);
        runtime(false).block_on(async {
            let url = stub.url.clone();
            let task =
                tokio::spawn(
                    async move { VaultTransitKms::new_async(url, "test-key", None).await },
                );
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    match stub.login_seen.try_recv() {
                        Ok(()) => break,
                        Err(mpsc::TryRecvError::Empty) => {
                            tokio::time::sleep(Duration::from_millis(5)).await
                        }
                        Err(mpsc::TryRecvError::Disconnected) => {
                            panic!("stub stopped before login")
                        }
                    }
                }
            })
            .await
            .expect("login reached stub");
            task.abort();
            match task.await {
                Err(error) => assert!(error.is_cancelled()),
                Ok(_) => panic!("constructor completed instead of being cancelled"),
            }
            stub.release_login.send(()).unwrap();
        });
        assert_eq!(stub.finish(), ["/v1/auth/approle/login"]);
    });
}
