//! Fixed-seed fixtures shared by the fuzz targets (built once per process).
#![allow(dead_code)]

use chacha20::ChaCha20Rng;
use pqratchet::handshake::{PreKeyOptions, PreKeySecrets};
use pqratchet::{IdentityKeyPair, Session, StorageKey};
use rand_core::SeedableRng;
use std::sync::OnceLock;

pub fn rng() -> ChaCha20Rng {
    ChaCha20Rng::from_seed([42; 32])
}

pub const KEY: [u8; 32] = [7; 32];

pub struct Fixture {
    /// Bob's identity secret (hybrid: 64 bytes).
    pub bob_secret: Vec<u8>,
    /// Bob's prekeys, exported (so each run starts from the same state).
    pub prekeys: Vec<u8>,
    /// An established Bob session, exported.
    pub bob_session: Vec<u8>,
    /// Valid inputs, useful as seeds.
    pub prekey_message: Vec<u8>,
    pub message: Vec<u8>,
    /// A post-quantum Bob session in the middle of an ML-KEM exchange,
    /// exported, and the next genuine message for it.
    pub pq_bob_session: Vec<u8>,
    pub pq_message: Vec<u8>,
}

pub fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let mut r = rng();
        let key = StorageKey::from_bytes(KEY);
        let alice = IdentityKeyPair::generate(&mut r);
        let bob = IdentityKeyPair::generate(&mut r);
        let (mut up, mut pk) =
            PreKeySecrets::generate(&bob, PreKeyOptions { one_time_prekeys: 2, kem_one_time_prekeys: 2 }, &mut r);
        let prekeys = pk.export_encrypted(&key, &mut r).expect("export");
        let (mut a, m0) = Session::initiate(&alice, &up.next_bundle(), b"m0", &mut r).expect("init");
        let (b, _) = Session::accept(&bob, &mut pk, &m0, &mut r).expect("accept");
        let message = a.encrypt(b"m1").expect("enc");
        let (mut pa, p0) = Session::initiate_pq(&alice, &up.next_bundle(), b"p0", &mut r).expect("init");
        let (mut pb, _) = Session::accept(&bob, &mut pk, &p0, &mut r).expect("accept");
        for _ in 0..55 {
            let m = pb.encrypt(b"x").expect("enc");
            pa.decrypt(&m, &mut r).expect("dec");
            let m = pa.encrypt(b"y").expect("enc");
            pb.decrypt(&m, &mut r).expect("dec");
        }
        let pq_message = pa.encrypt(b"m1").expect("enc");
        Fixture {
            pq_bob_session: pb.export_encrypted(&key, &mut r).expect("export"),
            pq_message,
            bob_secret: bob.to_secret_bytes().to_vec(),
            prekeys,
            bob_session: b.export_encrypted(&key, &mut r).expect("export"),
            prekey_message: m0,
            message,
        }
    })
}
