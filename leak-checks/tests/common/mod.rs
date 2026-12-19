//! Shared helpers: a "graveyard" allocator and a decoder for storage blobs.
#![allow(dead_code, unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// While `CAPTURE` is on, freed blocks are *not* returned to the system:
/// they are kept, untouched, so a test can see what a memory dump of freed
/// heap would contain. Anything wiped before free shows up as zeros.
pub struct Graveyard;
pub static CAPTURE: AtomicBool = AtomicBool::new(false);
const SLOTS: usize = 1 << 20;
static NEXT: AtomicUsize = AtomicUsize::new(0);
static PTRS: [AtomicUsize; SLOTS] = [const { AtomicUsize::new(0) }; SLOTS];
static LENS: [AtomicUsize; SLOTS] = [const { AtomicUsize::new(0) }; SLOTS];

unsafe impl GlobalAlloc for Graveyard {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if CAPTURE.load(Ordering::SeqCst) {
            let i = NEXT.fetch_add(1, Ordering::SeqCst);
            if i < SLOTS {
                PTRS[i].store(p as usize, Ordering::SeqCst);
                LENS[i].store(l.size(), Ordering::SeqCst);
                return; // leak on purpose: keep the freed bytes
            }
        }
        unsafe { System.dealloc(p, l) }
    }
}

/// Does any captured freed block contain `needle`?
pub fn graveyard_contains(needle: &[u8]) -> bool {
    let n = NEXT.load(Ordering::SeqCst).min(SLOTS);
    (0..n).any(|i| {
        let (p, len) = (PTRS[i].load(Ordering::SeqCst), LENS[i].load(Ordering::SeqCst));
        let block = unsafe { std::slice::from_raw_parts(p as *const u8, len) };
        block.windows(needle.len()).any(|w| w == needle)
    })
}

pub fn graveyard_blocks() -> usize {
    NEXT.load(Ordering::SeqCst).min(SLOTS)
}

/// Independent re-implementation of `storage::open` (SPEC §17), so a test
/// can read the secrets a saved session holds.
pub fn open_blob(key: &[u8; 32], blob: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let (prefix, ct) = blob.split_at(38);
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(&prefix[6..]), key);
    let mut okm = [0u8; 44];
    hk.expand(b"cryptarch_Storage_v1", &mut okm).unwrap();
    let k: [u8; 32] = okm[..32].try_into().unwrap();
    let n: [u8; 12] = okm[32..].try_into().unwrap();
    chacha20poly1305::ChaCha20Poly1305::new(&k.into())
        .decrypt(&n.into(), Payload { msg: ct, aad: prefix })
        .expect("blob opens")
}

pub struct Rd<'a>(pub &'a [u8]);
impl<'a> Rd<'a> {
    pub fn take(&mut self, n: usize) -> &'a [u8] {
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    pub fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }
    pub fn u32(&mut self) -> u32 {
        u32::from_be_bytes(self.take(4).try_into().unwrap())
    }
    pub fn opt32(&mut self) -> Option<[u8; 32]> {
        if self.u8() == 1 { Some(self.take(32).try_into().unwrap()) } else { None }
    }
}

/// Secrets in a classic (version 1) session state: (rk, cks, ckr, [(n, mk)]).
pub struct DrSecrets {
    pub dhs: [u8; 32],
    pub rk: [u8; 32],
    pub cks: Option<[u8; 32]>,
    pub ckr: Option<[u8; 32]>,
    pub skipped: Vec<(u32, [u8; 32])>,
}

pub fn parse_session(state: &[u8]) -> (DrSecrets, usize) {
    let mut r = Rd(state);
    let mut version = r.u8();
    if version == 5 {
        // A padded session (SPEC §29.4): inner version, then the 5-byte
        // padding policy, then that version's layout.
        version = r.u8();
        r.take(5);
    }
    if version >= 3 {
        // Version-2 sessions (hybrid identities): initiator, signed flag,
        // then the two typed identity keys, length-prefixed.
        r.take(2);
        for _ in 0..2 {
            let l = r.u32() as usize;
            r.take(l);
        }
        r.take(32);
    } else {
        r.take(1 + 32 + 32 + 32);
    }
    if r.u8() == 1 {
        let l = r.u32() as usize;
        r.take(l);
    }
    r.take(4 + 8 + 4);
    let ad = r.u32() as usize;
    r.take(ad);
    let dhs = r.take(32).try_into().unwrap();
    r.opt32();
    let rk = r.take(32).try_into().unwrap();
    let cks = r.opt32();
    let ckr = r.opt32();
    r.take(12 + 8);
    let count = r.u32();
    let mut skipped = Vec::new();
    for _ in 0..count {
        r.take(32);
        let n = r.u32();
        r.take(8);
        skipped.push((n, r.take(32).try_into().unwrap()));
    }
    let used = state.len() - r.0.len();
    (DrSecrets { dhs, rk, cks, ckr, skipped }, used)
}
