//! The keyed state inside every HMAC and HKDF object must be wiped when the
//! object is dropped. An `Hmac<Sha256>` holds two keyed SHA-256 states
//! (H(K xor ipad), H(K xor opad)); `hkdf::Hkdf` holds an `Hmac` keyed by the
//! PRK. Those bytes alone recompute every output under the key, so they are as
//! secret as the key. `hmac`'s own `zeroize` feature wipes only the block
//! buffer: the states are wiped only if `sha2` is built with its `zeroize`
//! feature, which the main crate enables. This test fails if that is undone.
//!
//! It reads memory after a value was dropped in place, which is why it lives
//! in this crate (the library forbids unsafe code).
#![allow(unsafe_code)]

use core::mem::{MaybeUninit, size_of};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

fn bytes_of<T>(p: *const T) -> Vec<u8> {
    // SAFETY: the slot was fully initialised, then dropped in place; the bytes are still readable.
    unsafe { core::slice::from_raw_parts(p.cast::<u8>(), size_of::<T>()).to_vec() }
}

#[test]
fn hmac_state_is_wiped_on_drop() {
    let key = [0x5au8; 32];
    let mut slot = MaybeUninit::<Hmac<Sha256>>::uninit();
    // SAFETY: write a valid value, then drop it exactly once.
    unsafe {
        slot.as_mut_ptr().write(Hmac::<Sha256>::new_from_slice(&key).expect("key"));
        core::ptr::drop_in_place(slot.as_mut_ptr());
    }
    let residue = bytes_of(slot.as_ptr());
    let nonzero = residue.iter().filter(|b| **b != 0).count();
    assert_eq!(nonzero, 0, "{nonzero} of {} bytes of a dropped Hmac<Sha256> are not zero", residue.len());
}

#[test]
fn hkdf_state_is_wiped_on_drop() {
    let (salt, ikm) = ([0x33u8; 32], [0x77u8; 32]);
    let mut slot = MaybeUninit::<Hkdf<Sha256>>::uninit();
    // SAFETY: write a valid value, then drop it exactly once.
    unsafe {
        slot.as_mut_ptr().write(Hkdf::<Sha256>::new(Some(&salt), &ikm));
        core::ptr::drop_in_place(slot.as_mut_ptr());
    }
    let residue = bytes_of(slot.as_ptr());
    let nonzero = residue.iter().filter(|b| **b != 0).count();
    assert_eq!(nonzero, 0, "{nonzero} of {} bytes of a dropped Hkdf<Sha256> are not zero", residue.len());
}
