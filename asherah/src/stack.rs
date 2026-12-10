//! Stack headroom for calls that can make network round trips.
//!
//! Building the AWS SDK clients and the TLS handshakes behind KMS and
//! metastore calls need more stack than some host threads have. musl
//! (Alpine) gives every thread except the main one 128 KiB, and Go callers
//! using purego run FFI calls on whichever runtime thread the goroutine is on,
//! so those calls overflowed the stack and crashed with SIGSEGV.
//!
//! [`with_stack`] wraps only those calls: building a factory, and the sync KMS
//! and metastore calls behind it. A cached encrypt or decrypt doesn't reach a
//! wrapped call, so it never switches stacks. When a call does switch, the
//! switch costs a few microseconds next to a network round trip.

/// Minimum stack left before a wrapped call switches stacks. Building a factory
/// against a TLS endpoint needs about 150 KiB, so this leaves headroom over that
/// while staying under the 1 MiB or so that threads in managed runtimes (Ruby,
/// for example) have left when they call in.
const RED_ZONE: usize = 256 * 1024;

/// Size of the stack a wrapped call switches to.
const GROW_SIZE: usize = 8 * 1024 * 1024;

/// Run `f`, on a separately allocated [`GROW_SIZE`] stack if the current
/// thread has less than [`RED_ZONE`] of stack left, and in place otherwise.
///
/// If the new stack can't be allocated (for example under an address-space
/// limit), this returns an error instead of panicking. Panics from `f` itself
/// propagate to the caller unchanged.
pub(crate) fn with_stack<T>(f: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
    if stacker::remaining_stack().is_some_and(|left| left >= RED_ZONE) {
        return f();
    }
    // `stacker::grow` panics if it can't map the new stack. The outer
    // `catch_unwind` turns that into an error. The inner one catches a panic
    // from `f` on the new stack, so it can be resumed unchanged here instead
    // of being reported as an allocation failure.
    let grown = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        stacker::grow(GROW_SIZE, || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        })
    }));
    match grown {
        Ok(Ok(result)) => result,
        Ok(Err(from_f)) => std::panic::resume_unwind(from_f),
        Err(payload) => Err(anyhow::anyhow!(
            "failed to allocate a {} MiB stack for a call on a thread with less than {} KiB \
             of stack left: {}",
            GROW_SIZE / (1024 * 1024),
            RED_ZONE / 1024,
            panic_message(payload.as_ref())
        )),
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied())
        .unwrap_or("unknown error")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn on_small_thread<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap()
    }

    #[test]
    fn runs_in_place_with_enough_stack() {
        let outer = stacker::remaining_stack().unwrap();
        let inner = with_stack(|| Ok(stacker::remaining_stack().unwrap())).unwrap();
        // Same stack: `inner` is a little less than `outer`, not a new 8 MiB.
        assert!(inner <= outer, "inner={inner} outer={outer}");
    }

    #[test]
    fn grows_on_a_small_thread() {
        let inner =
            on_small_thread(|| with_stack(|| Ok(stacker::remaining_stack().unwrap())).unwrap());
        assert!(inner > 4 * 1024 * 1024, "inner={inner}");
    }

    #[test]
    fn returns_the_callback_error() {
        let err = on_small_thread(|| with_stack::<()>(|| anyhow::bail!("boom")).unwrap_err());
        assert_eq!(err.to_string(), "boom");
    }

    #[test]
    fn block_in_place_works_on_the_grown_stack() {
        // The sync KMS and metastore helpers call `block_in_place` when they
        // run on a tokio worker. Check that still works after a switch.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_stack_size(128 * 1024)
            .enable_all()
            .build()
            .unwrap();
        let got = rt.block_on(async {
            tokio::spawn(async {
                with_stack(|| {
                    let inner = tokio::runtime::Handle::current();
                    Ok(tokio::task::block_in_place(|| {
                        inner.block_on(async { stacker::remaining_stack().unwrap() })
                    }))
                })
                .unwrap()
            })
            .await
            .unwrap()
        });
        assert!(got > 4 * 1024 * 1024, "remaining={got}");
    }

    #[test]
    fn propagates_a_panic_from_the_callback() {
        let joined = std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(|| with_stack::<()>(|| panic!("from callback")))
            .unwrap()
            .join();
        let payload = joined.unwrap_err();
        assert_eq!(panic_message(payload.as_ref()), "from callback");
    }
}
