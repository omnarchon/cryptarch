#![no_main]
//! The erasure-code chunk decoder (and `reed-solomon-simd` under it) on
//! chunks an authenticated peer chose. Ordinary fuzzing of `Session::decrypt`
//! cannot reach this: it stops at message authentication.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| pqratchet::pq_ratchet::fuzz_decoder(data));
