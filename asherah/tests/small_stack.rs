#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Regression test for stack overflows on small-stack threads.
//!
//! musl (Alpine) gives every thread except the main one a 128 KiB stack, and
//! Go callers using purego call into the library on arbitrary runtime threads.
//! Building the AWS SDK clients and making a KMS call needed more than that, so
//! those calls crashed with SIGSEGV. `asherah::stack` gives the calls that can
//! reach the network enough stack.
//!
//! This test runs the same calls on a thread created with a 128 KiB stack, so
//! it reproduces the crash on any libc, not only on musl. AWS calls go to a
//! local listener that accepts TCP connections and then closes them, so no
//! request reaches AWS and none is authenticated: the build and the KMS call
//! must fail with an error, not crash the process.

use std::net::TcpListener;
use std::sync::Arc;

use asherah::builders::{
    factory_from_resolved, KmsConfig, MetastoreConfig, PolicyConfig, ResolvedConfig,
};

/// Thread stack size that musl uses by default for non-main threads.
const MUSL_THREAD_STACK: usize = 128 * 1024;

/// Accept connections on a local port and close each one immediately, so every
/// AWS request fails fast with a connection error.
fn closing_listener() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(std::thread::spawn(move || {
        for conn in listener.incoming() {
            drop(conn);
        }
    }));
    format!("https://{addr}")
}

fn aws_kms_config() -> ResolvedConfig {
    ResolvedConfig {
        service_name: "svc".into(),
        product_id: "prod".into(),
        region_suffix: None,
        recovery_region_suffixes: Vec::new(),
        self_heal_recovered_keys: false,
        aws_profile_name: None,
        metastore: MetastoreConfig::Memory,
        kms: KmsConfig::Aws {
            region_map: None,
            preferred_region: None,
            key_id: Some(
                "arn:aws:kms:us-west-2:111111111111:key/00000000-0000-0000-0000-000000000000"
                    .into(),
            ),
            region: Some("us-west-2".into()),
        },
        policy: PolicyConfig::default(),
    }
}

#[test]
fn aws_kms_factory_and_encrypt_on_a_musl_sized_thread() {
    // Fake credentials keep the SDK from probing IMDS or reading the host's
    // AWS profile, and the endpoint override keeps every call on this host.
    // This file holds a single test, so setting process env is safe here.
    std::env::set_var("AWS_ENDPOINT_URL", closing_listener());
    std::env::set_var("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE");
    std::env::set_var("AWS_SECRET_ACCESS_KEY", "fake");
    std::env::set_var("AWS_EC2_METADATA_DISABLED", "true");
    std::env::set_var("AWS_MAX_ATTEMPTS", "1");

    let config = Arc::new(aws_kms_config());
    let joined = std::thread::Builder::new()
        .stack_size(MUSL_THREAD_STACK)
        .spawn(move || {
            let factory = factory_from_resolved(&config).expect("building the factory");
            let session = factory.get_session("partition");
            // The KMS call fails because nothing answers the request. Reaching
            // the error at all means the call had enough stack.
            let err = session
                .encrypt(b"secret")
                .expect_err("encrypt cannot succeed without KMS");
            format!("{err:#}")
        })
        .unwrap()
        .join();
    // A stack overflow kills the whole test process with SIGSEGV, so getting
    // here at all is the main check.
    let err = joined.expect("the small-stack thread panicked");
    // The SDK got as far as sending the request: the connection failed in TLS
    // because the listener closes it, which is the error to expect.
    assert!(err.contains("dispatch failure"), "unexpected error: {err}");
}
