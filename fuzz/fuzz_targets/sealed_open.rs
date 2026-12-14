#![no_main]
//! `sealed::open` on arbitrary bytes. Must never panic, and a genuine
//! envelope must still open afterwards (opening keeps no state).

use libfuzzer_sys::fuzz_target;
use pqratchet::sealed::{self, Opened, RecipientKeyPair};
use pqratchet::{IdentityKeyPair, Padding};
use std::sync::OnceLock;

mod common;

struct Fixture {
    keys: RecipientKeyPair,
    envelope: Vec<u8>,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let mut r = common::rng();
        let bob = IdentityKeyPair::generate(&mut r);
        let alice = IdentityKeyPair::generate(&mut r);
        let (keys, public) = RecipientKeyPair::generate(&bob, 1, u64::MAX, &mut r).expect("generate");
        let to = public.verify(bob.public(), 0).expect("verify");
        let envelope = sealed::seal(&to, alice.public(), b"m", Padding::default(), &mut r).expect("seal");
        Fixture { keys, envelope }
    })
}

fuzz_target!(|data: &[u8]| {
    let f = fixture();
    if let Ok(Opened::Message(m)) = sealed::open(&f.keys, data) {
        assert!(m.message.len() <= sealed::MAX_MESSAGE_LEN);
    }
    assert!(matches!(sealed::open(&f.keys, &f.envelope), Ok(Opened::Message(_))));
});
