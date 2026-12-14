//! RAM budgets for embedded and mobile targets (roadmap Phase 7): a full
//! hybrid handshake plus a post-quantum-ratchet conversation must fit in a
//! fixed stack and a fixed peak heap. Run in release mode (debug builds use
//! several times more stack): `cargo test --release --test budget`.
//! Raise a budget only on purpose, and note it in the changelog.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use pqratchet_embed::*;
use zeroize::Zeroizing;

/// Stack for the whole flow, in a thread of exactly this size. Measured
/// need on x86-64 in December 2026: between 128 and 160 KiB.
const STACK_BUDGET: usize = 192 * 1024;
/// Peak heap for the whole flow (both parties' state at once). Measured in
/// December 2026: about 270 KB.
const HEAP_BUDGET: usize = 384 * 1024;

struct Counting;
static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: forwards to the system allocator and only adds counters.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let now = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

fn flow() -> Result<()> {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let store = PreKeyStore::new(&bob, 1)?;
    let upload = store.upload(&bob)?;
    let opts = SessionOptions { post_quantum_ratchet: true, sign_initiator: true, ..Default::default() };
    let s = initiate_session(&alice, upload.bundles[0].clone(), Zeroizing::new(b"hello".to_vec()), opts)?;
    let r = accept_session(&bob, &store, s.message, SessionOptions::default())?;
    for i in 0..40u8 {
        let (from, to) = if i % 2 == 0 { (&r.session, &s.session) } else { (&s.session, &r.session) };
        assert_eq!(
            to.decrypt(from.encrypt(Zeroizing::new(vec![i; 200]))?)?.as_deref().map(Vec::as_slice),
            Some(&[i; 200][..])
        );
    }
    let key = generate_storage_key();
    let blob = s.session.export_encrypted(key.clone())?;
    Session::import_encrypted(key, blob, None)?;
    Ok(())
}

#[test]
#[cfg_attr(debug_assertions, ignore = "budgets are for release builds")]
fn handshake_and_conversation_fit_the_ram_budget() {
    let baseline = CURRENT.load(Ordering::Relaxed);
    PEAK.store(baseline, Ordering::Relaxed);
    let result = std::thread::Builder::new()
        .stack_size(STACK_BUDGET)
        .spawn(flow)
        .expect("spawn")
        .join()
        .expect("flow overflowed its stack budget or panicked");
    assert_eq!(result, Ok(()));
    let peak = PEAK.load(Ordering::Relaxed) - baseline;
    println!("peak heap: {peak} bytes (budget {HEAP_BUDGET}); stack budget {STACK_BUDGET}");
    assert!(peak <= HEAP_BUDGET, "peak heap {peak} over budget {HEAP_BUDGET}");
}
