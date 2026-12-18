//! A global allocator that wipes every block before freeing it.
//!
//! Every plaintext a Swift or Kotlin app decrypts reaches it in a
//! `RustBuffer`: the foreign code copies the bytes out, then hands the
//! buffer back to `ffi_pqratchet_rustbuffer_free`, which drops it as a
//! `Vec<u8>`. UniFFI gives a type no say in that free (it is the same
//! function for every buffer), so a custom `FfiConverter` cannot wipe it;
//! the allocator can. Wiping in `dealloc` also covers blocks given up by a
//! `realloc` (the default `realloc` allocates, copies and calls `dealloc`)
//! and any other temporary copy on the Rust side.
//!
//! The wipe uses volatile writes ([`zeroize`]), so the compiler cannot drop
//! it as a dead store before the free.

use core::alloc::{GlobalAlloc, Layout};

use zeroize::Zeroize;

/// Wraps an allocator `A` and wipes each block before `A` frees it.
#[derive(Debug, Default)]
pub struct WipeOnFree<A>(pub A);

// SAFETY: allocation is delegated to `A` unchanged. `dealloc` only writes
// to the `layout.size()` bytes of a block the caller owns and is giving
// up, then passes the same pointer and layout to `A`.
unsafe impl<A: GlobalAlloc> GlobalAlloc for WipeOnFree<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() != 0 {
            // SAFETY: `ptr` was returned by this allocator for `layout`, so
            // it is valid for writes of `layout.size()` bytes until freed.
            unsafe { core::slice::from_raw_parts_mut(ptr, layout.size()) }.zeroize();
        }
        // SAFETY: same contract as the caller's.
        unsafe { self.0.dealloc(ptr, layout) }
    }

    // `realloc` is left to the trait's default (alloc, copy, `dealloc`), so
    // the old block is wiped too. Growing in place would be faster but
    // could leave the old bytes behind when the system allocator moves the
    // block itself.
}
