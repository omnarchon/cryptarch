//! Swift and Kotlin bindings for pqratchet.
//!
//! **Experimental. Not audited. Do not use to protect real people yet.**
//!
//! All the exported types live in `pqratchet-embed` (behind its `uniffi`
//! feature); this crate only links them into one library and re-exports
//! their scaffolding so `uniffi-bindgen` finds it. Generate the foreign
//! code with `bindings/uniffi/generate.sh`.
//!
//! With the default `wipe-on-free` feature the library installs a global
//! allocator that wipes every heap block before freeing it ([`WipeOnFree`]),
//! including the buffer each returned plaintext travels in, which Swift or
//! Kotlin frees after copying it out (issue #33).

// The allocator implements `GlobalAlloc`, which is an unsafe trait.
#![allow(unsafe_code)]

mod wipe;

pub use wipe::WipeOnFree;
#[cfg(debug_assertions)]
#[doc(hidden)]
pub use wipe::wiped_blocks;

#[cfg(all(feature = "wipe-on-free", not(test)))]
#[global_allocator]
static ALLOCATOR: WipeOnFree<std::alloc::System> = WipeOnFree(std::alloc::System);

pqratchet_embed::uniffi_reexport_scaffolding!();
pub use pqratchet_embed::*;

#[cfg(test)]
mod tests;
