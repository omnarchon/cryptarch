//! Issue #33: the buffer that carries a plaintext to Swift or Kotlin is
//! wiped when the foreign side frees it.

use core::alloc::{GlobalAlloc, Layout};
use std::alloc::System;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use zeroize::Zeroizing;

use crate::{SecretBytes, UniFfiTag, WipeOnFree};

/// The system allocator, plus a look at one watched block just before it
/// is freed (after [`WipeOnFree`] has had its turn).
struct Spy;

static WATCHED: AtomicUsize = AtomicUsize::new(0);
static FREED: AtomicBool = AtomicBool::new(false);
static LEFT_NONZERO: AtomicBool = AtomicBool::new(false);
/// One watched block at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

unsafe impl GlobalAlloc for Spy {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr as usize == WATCHED.load(Ordering::SeqCst) {
            let block = unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
            LEFT_NONZERO.store(block.iter().any(|&b| b != 0), Ordering::SeqCst);
            FREED.store(true, Ordering::SeqCst);
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: WipeOnFree<Spy> = WipeOnFree(Spy);

/// Lower `value` as a return value, free the buffer the way the generated
/// Swift and Kotlin code does, and say whether any byte survived the free.
fn bytes_left_after_foreign_free<T: uniffi::Lower<UniFfiTag, FfiType = uniffi::RustBuffer>>(value: T) -> bool {
    let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let buf = <T as uniffi::Lower<UniFfiTag>>::lower(value);
    assert!(!buf.is_empty());
    WATCHED.store(buf.data_pointer() as usize, Ordering::SeqCst);
    FREED.store(false, Ordering::SeqCst);
    let mut status = uniffi::RustCallStatus::default();
    // SAFETY: `buf` came from Rust and is freed exactly once.
    unsafe { crate::ffi_cryptarch_embed_rustbuffer_free(buf, &mut status) };
    WATCHED.store(0, Ordering::SeqCst);
    assert!(FREED.load(Ordering::SeqCst), "the watched buffer was not freed");
    LEFT_NONZERO.load(Ordering::SeqCst)
}

#[test]
fn returned_plaintext_buffer_is_wiped_when_freed() {
    let plaintext: SecretBytes = Zeroizing::new(vec![0xA5; 1000]);
    assert!(!bytes_left_after_foreign_free(plaintext));
    // `Session::decrypt` returns `Option<SecretBytes>`.
    let plaintext: Option<SecretBytes> = Some(Zeroizing::new(b"meet at noon".to_vec()));
    assert!(!bytes_left_after_foreign_free(plaintext));
}

#[test]
fn reallocated_blocks_are_wiped() {
    let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let mut v: Vec<u8> = Vec::with_capacity(16);
    v.extend_from_slice(&[0x5A; 16]);
    WATCHED.store(v.as_ptr() as usize, Ordering::SeqCst);
    FREED.store(false, Ordering::SeqCst);
    v.reserve(1 << 20); // moves the block
    WATCHED.store(0, Ordering::SeqCst);
    assert!(FREED.load(Ordering::SeqCst), "the old block was not freed");
    assert!(!LEFT_NONZERO.load(Ordering::SeqCst));
    assert_eq!(v, [0x5A; 16]);
}
