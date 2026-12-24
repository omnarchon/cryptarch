//! Does the C ABI leave secrets in freed heap memory? (The C crate uses the system allocator;
//! the UniFFI crate wraps it in a wipe-on-free allocator, the C crate does not.)
//! Run: cargo test -- --test-threads=1 --nocapture
mod graveyard;
use embed::{Identity, PreKeyStore, Session};
use graveyard::*;
use pqc::*;
use std::ptr::{null, null_mut};
use std::sync::atomic::Ordering;

#[global_allocator]
static A: Graveyard = Graveyard;

const PLAINTEXT: &[u8] = b"PLAINTEXT-MARKER-7f3a9c-do-not-leak-me!!";
const KEY: [u8; 32] = *b"STORAGE-KEY-MARKER-0123456789abc";

struct Pair { alice: *mut Identity, bob: *mut Identity, store: *mut PreKeyStore, a: *mut Session, b: *mut Session }

fn empty() -> PqBytes { PqBytes { ptr: null_mut(), len: 0 } }
fn bytes(b: &PqBytes) -> Vec<u8> { if b.len == 0 { vec![] } else { unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec() } }

unsafe fn pair() -> Pair { unsafe {
    let (mut alice, mut bob, mut store) = (null_mut(), null_mut(), null_mut());
    assert_eq!(pq_identity_generate(&mut alice), 0);
    assert_eq!(pq_identity_generate(&mut bob), 0);
    assert_eq!(pq_prekeys_new(bob, 4, &mut store), 0);
    let mut up = null_mut();
    assert_eq!(pq_prekeys_upload(store, bob, &mut up), 0);
    let (mut bp, mut bl) = (null(), 0usize);
    assert_eq!(pq_upload_bundle(up, 0, &mut bp, &mut bl), 0);
    let bundle = std::slice::from_raw_parts(bp, bl).to_vec();
    pq_upload_free(up);
    let (mut a, mut first) = (null_mut(), empty());
    assert_eq!(pq_session_initiate(alice, bundle.as_ptr(), bundle.len(), b"hello".as_ptr(), 5, null(), &mut a, &mut first), 0);
    let (mut b, mut pt, mut cover) = (null_mut(), empty(), false);
    assert_eq!(pq_session_accept(bob, store, first.ptr, first.len, null(), &mut b, &mut pt, &mut cover), 0);
    pq_bytes_free(&mut pt); pq_bytes_free(&mut first);
    // Bob replies so both sides can send
    let mut r = empty();
    assert_eq!(pq_session_encrypt(b, b"r".as_ptr(), 1, &mut r), 0);
    let (mut pt2, mut cv2) = (empty(), false);
    assert_eq!(pq_session_decrypt(a, r.ptr, r.len, &mut pt2, &mut cv2), 0);
    pq_bytes_free(&mut pt2); pq_bytes_free(&mut r);
    Pair { alice, bob, store, a, b }
} }

fn report(what: &str, needle: &[u8]) -> usize {
    let hits = find(needle);
    println!("  [{what}] freed blocks captured: {}, containing the secret: {} {:?}", blocks(), hits.len(), hits);
    hits.len()
}

#[test]
fn plaintext_returned_by_decrypt_is_not_left_in_freed_heap() { unsafe {
    let p = pair();
    let mut ct = empty();
    assert_eq!(pq_session_encrypt(p.a, PLAINTEXT.as_ptr(), PLAINTEXT.len(), &mut ct), 0);
    let wire = bytes(&ct); pq_bytes_free(&mut ct);

    reset(); CAPTURE.store(true, Ordering::SeqCst);
    let (mut pt, mut cover) = (empty(), false);
    assert_eq!(pq_session_decrypt(p.b, wire.as_ptr(), wire.len(), &mut pt, &mut cover), 0);
    CAPTURE.store(false, Ordering::SeqCst);
    assert_eq!(bytes(&pt), PLAINTEXT);
    let during = report("during pq_session_decrypt", PLAINTEXT);

    reset(); CAPTURE.store(true, Ordering::SeqCst);
    pq_bytes_free(&mut pt);
    CAPTURE.store(false, Ordering::SeqCst);
    let after = report("pq_bytes_free(plaintext)", PLAINTEXT);
    assert_eq!(during + after, 0, "plaintext found in freed heap memory");
} }

#[test]
fn plaintext_passed_to_encrypt_is_not_left_in_freed_heap() { unsafe {
    let p = pair();
    reset(); CAPTURE.store(true, Ordering::SeqCst);
    let mut ct = empty();
    assert_eq!(pq_session_encrypt(p.a, PLAINTEXT.as_ptr(), PLAINTEXT.len(), &mut ct), 0);
    CAPTURE.store(false, Ordering::SeqCst);
    let n = report("during pq_session_encrypt", PLAINTEXT);
    pq_bytes_free(&mut ct);
    assert_eq!(n, 0, "encrypt input found in freed heap memory");
} }

#[test]
fn first_message_plaintext_of_accept_is_not_left_in_freed_heap() { unsafe {
    let (mut alice, mut bob, mut store, mut up) = (null_mut(), null_mut(), null_mut(), null_mut());
    pq_identity_generate(&mut alice); pq_identity_generate(&mut bob); pq_prekeys_new(bob, 2, &mut store); pq_prekeys_upload(store, bob, &mut up);
    let (mut bp, mut bl) = (null(), 0usize); pq_upload_bundle(up, 0, &mut bp, &mut bl);
    let bundle = std::slice::from_raw_parts(bp, bl).to_vec();
    let (mut a, mut first) = (null_mut(), empty());
    assert_eq!(pq_session_initiate(alice, bundle.as_ptr(), bundle.len(), PLAINTEXT.as_ptr(), PLAINTEXT.len(), null(), &mut a, &mut first), 0);
    let wire = bytes(&first);
    reset(); CAPTURE.store(true, Ordering::SeqCst);
    let (mut b, mut pt, mut cover) = (null_mut(), empty(), false);
    assert_eq!(pq_session_accept(bob, store, wire.as_ptr(), wire.len(), null(), &mut b, &mut pt, &mut cover), 0);
    CAPTURE.store(false, Ordering::SeqCst);
    let n = report("during pq_session_accept", PLAINTEXT);
    pq_bytes_free(&mut pt);
    assert_eq!(n, 0);
} }

#[test]
fn storage_key_is_not_left_in_freed_heap() { unsafe {
    let p = pair();
    reset(); CAPTURE.store(true, Ordering::SeqCst);
    let mut blob = empty();
    assert_eq!(pq_session_export(p.a, KEY.as_ptr(), 32, &mut blob), 0);
    let mut s = null_mut();
    assert_eq!(pq_session_import(KEY.as_ptr(), 32, blob.ptr, blob.len, null(), 0, &mut s), 0);
    let mut idb = empty();
    assert_eq!(pq_identity_export(p.alice, KEY.as_ptr(), 32, &mut idb), 0);
    let mut id2 = null_mut();
    assert_eq!(pq_identity_import(KEY.as_ptr(), 32, idb.ptr, idb.len, &mut id2), 0);
    CAPTURE.store(false, Ordering::SeqCst);
    let n = report("export/import with the storage key", &KEY);
    pq_bytes_free(&mut blob); pq_bytes_free(&mut idb);
    assert_eq!(n, 0, "storage key found in freed heap memory");
} }

#[test]
fn plaintext_with_spare_capacity_survives_the_shrink_to_boxed_slice() { unsafe {
    // PqBytes::from_secret moves a Vec<u8> into a Box<[u8]>: if capacity > len that is a realloc,
    // and the old block is freed without being wiped. Vary the plaintext length to cover both.
    let p = pair();
    let mut leaks = 0;
    for len in [16usize, 17, 31, 40, 63, 64, 65, 100, 255, 256, 500, 1000, 4000] {
        let secret: Vec<u8> = (0..len).map(|i| if i % 40 < PLAINTEXT.len() { PLAINTEXT[i % 40] } else { b'.' }).collect();
        let needle = &secret[..16]; // a 16-byte unique marker prefix: shorter needles match noise
        let mut ct = empty();
        assert_eq!(pq_session_encrypt(p.a, secret.as_ptr(), secret.len(), &mut ct), 0);
        let wire = bytes(&ct); pq_bytes_free(&mut ct);
        reset(); CAPTURE.store(true, Ordering::SeqCst);
        let (mut pt, mut cover) = (empty(), false);
        assert_eq!(pq_session_decrypt(p.b, wire.as_ptr(), wire.len(), &mut pt, &mut cover), 0);
        pq_bytes_free(&mut pt);
        CAPTURE.store(false, Ordering::SeqCst);
        let hits = find(needle);
        if !hits.is_empty() { leaks += 1; println!("  plaintext len {len}: {} freed block(s) still hold it, sizes {:?}", hits.len(), hits); }
    }
    assert_eq!(leaks, 0, "plaintext survived in freed heap for {leaks} lengths");
} }
