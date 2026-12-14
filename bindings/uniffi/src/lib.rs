//! Swift and Kotlin bindings for pqratchet.
//!
//! **Experimental. Not audited. Do not use to protect real people yet.**
//!
//! All the exported types live in `pqratchet-embed` (behind its `uniffi`
//! feature); this crate only links them into one library and re-exports
//! their scaffolding so `uniffi-bindgen` finds it. Generate the foreign
//! code with `bindings/uniffi/generate.sh`.

pqratchet_embed::uniffi_reexport_scaffolding!();
pub use pqratchet_embed::*;
