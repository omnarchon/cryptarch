//! Hostile bytes into the UniFFI layer, as a hostile or buggy Swift/Kotlin side could send them:
//! 1. the secret-bytes converter (`ffi_secret.rs`) on malformed length prefixes;
//! 2. the exported scaffolding functions on random buffers (a status of 2 = a panic was caught).
use embed::UniFfiTag;
use uniffi::{FfiConverter, RustBuffer, RustCallStatus};
use zeroize::Zeroizing;

type Secret = Zeroizing<Vec<u8>>;

fn lift(bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    let r = std::panic::catch_unwind(|| <Secret as FfiConverter<UniFfiTag>>::try_lift(RustBuffer::from_vec(bytes)));
    match r {
        Ok(Ok(v)) => Ok(v.to_vec()),
        Ok(Err(e)) => Err(format!("error: {e}")),
        Err(_) => Err("PANIC".into()),
    }
}

#[test]
fn converter_rejects_malformed_length_prefixes_without_panicking() {
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("empty buffer", vec![], false),
        ("1-3 byte prefix", vec![0, 0, 1], false),
        ("length 0, nothing else", vec![0, 0, 0, 0], true),
        ("length 3, 3 bytes", vec![0, 0, 0, 3, 1, 2, 3], true),
        ("length 3, 2 bytes (short)", vec![0, 0, 0, 3, 1, 2], false),
        ("length 3, 4 bytes (trailing junk)", vec![0, 0, 0, 3, 1, 2, 3, 4], false),
        ("length -1", vec![0xff, 0xff, 0xff, 0xff], false),
        ("length i32::MIN", vec![0x80, 0, 0, 0], false),
        ("length i32::MAX, no data", vec![0x7f, 0xff, 0xff, 0xff], false),
        ("length i32::MAX, 16 bytes", { let mut v = vec![0x7f, 0xff, 0xff, 0xff]; v.extend([9u8; 16]); v }, false),
    ];
    for (name, bytes, ok) in cases {
        let r = lift(bytes);
        println!("  {name:<38} -> {r:?}");
        assert_ne!(r, Err("PANIC".into()), "{name}: panic");
        assert_eq!(r.is_ok(), ok, "{name}");
    }
}

#[test]
fn converter_round_trips_and_lengths_are_exact() {
    for len in [0usize, 1, 2, 255, 256, 65_535, 65_536, 1_000_000] {
        let secret: Secret = Zeroizing::new((0..len).map(|i| i as u8).collect());
        let buf = <Secret as FfiConverter<UniFfiTag>>::lower(secret.clone());
        assert_eq!(buf.len(), 4 + len);
        let back = <Secret as FfiConverter<UniFfiTag>>::try_lift(buf).expect("lift");
        assert_eq!(*back, *secret);
    }
}

// ---- scaffolding fuzz: every function that takes foreign bytes ----
unsafe extern "C" {
    fn uniffi_pqratchet_embed_fn_func_message_kind(bytes: RustBuffer, st: *mut RustCallStatus) -> RustBuffer;
    fn uniffi_pqratchet_embed_fn_constructor_session_import_encrypted(
        key: RustBuffer, blob: RustBuffer, marker: RustBuffer, st: *mut RustCallStatus) -> *const std::ffi::c_void;
    fn uniffi_pqratchet_embed_fn_constructor_identity_import_encrypted(
        key: RustBuffer, blob: RustBuffer, st: *mut RustCallStatus) -> *const std::ffi::c_void;
    fn uniffi_pqratchet_embed_fn_func_safety_number(a: RustBuffer, b: RustBuffer, st: *mut RustCallStatus) -> RustBuffer;
}

struct Rng(u64);
impl Rng { fn n(&mut self) -> u64 { self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15); let mut z = self.0; z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9); z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB); z ^ (z >> 31) } }

/// Hostile *values* (bytes of any length and content).
fn hostile(r: &mut Rng) -> Vec<u8> {
    let n = match r.n() % 5 { 0 => 0, 1 => (r.n() % 40) as usize, 2 => 32, 3 => 24, _ => (r.n() % 400) as usize };
    (0..n).map(|_| r.n() as u8).collect()
}
/// A well-formed lowered `Vec<u8>` argument: i32 length, then the bytes.
fn lowv(v: &[u8]) -> RustBuffer { let mut b = (v.len() as i32).to_be_bytes().to_vec(); b.extend_from_slice(v); RustBuffer::from_vec(b) }
/// A well-formed lowered `Option<Vec<u8>>` argument.
fn lowopt(v: Option<&[u8]>) -> RustBuffer { match v { None => RustBuffer::from_vec(vec![0]), Some(v) => { let mut b = vec![1u8]; b.extend((v.len() as i32).to_be_bytes()); b.extend_from_slice(v); RustBuffer::from_vec(b) } } }

#[test]
fn malformed_lowered_arguments_are_reported_by_uniffi_not_ub() {
    // A foreign side that sends a buffer which is not a valid lowered argument (the generated
    // Swift/Kotlin code never does) gets UniFFI's status 2 ("unexpected error"), not UB.
    let mut st = RustCallStatus::default();
    let out = unsafe { uniffi_pqratchet_embed_fn_func_message_kind(RustBuffer::from_vec(vec![0xff, 0xff]), &mut st) };
    drop(out);
    let code = st.code as i32;
    println!("  malformed lowered argument -> status {code}");
    assert_eq!(code, 2);
}

#[test]
fn scaffolding_functions_survive_hostile_values() {
    let mut r = Rng(42);
    let mut counts = [0u32; 4];
    let mut call = |name: &str, f: &mut dyn FnMut(&mut RustCallStatus)| {
        let mut st = RustCallStatus::default();
        f(&mut st);
        let c = st.code as i32 as usize;
        counts[c.min(3)] += 1;
        if c == 2 { println!("  !! {name}: a panic was caught by UniFFI (status 2)"); }
        if c != 0 { let eb = std::mem::take(&mut st.error_buf); drop(std::mem::ManuallyDrop::into_inner(eb)); }
    };
    for _ in 0..6000 {
        call("message_kind", &mut |st| unsafe { drop(uniffi_pqratchet_embed_fn_func_message_kind(lowv(&hostile(&mut r)), st)); });
        call("safety_number", &mut |st| unsafe { drop(uniffi_pqratchet_embed_fn_func_safety_number(lowv(&hostile(&mut r)), lowv(&hostile(&mut r)), st)); });
        call("identity_import", &mut |st| unsafe { let _ = uniffi_pqratchet_embed_fn_constructor_identity_import_encrypted(lowv(&hostile(&mut r)), lowv(&hostile(&mut r)), st); });
        call("session_import", &mut |st| unsafe {
            let m = hostile(&mut r);
            let _ = uniffi_pqratchet_embed_fn_constructor_session_import_encrypted(lowv(&hostile(&mut r)), lowv(&hostile(&mut r)), lowopt(if r.n() % 2 == 0 { None } else { Some(&m) }), st);
        });
    }
    println!("  status counts: ok={} error={} panic={} other={}", counts[0], counts[1], counts[2], counts[3]);
    assert_eq!(counts[2], 0, "UniFFI caught a panic");
}
