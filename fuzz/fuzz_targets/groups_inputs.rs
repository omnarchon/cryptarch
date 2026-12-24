#![no_main]
//! Group messaging (`pqratchet-groups`, on OpenMLS) on arbitrary bytes: a
//! member processing a message, someone joining from a Welcome, and a
//! member adding a key package. Must never panic, and refused input must
//! leave the group usable (the genuine next message still decrypts).

use libfuzzer_sys::fuzz_target;
use pqratchet::IdentityKeyPair;
use pqratchet_groups::{Group, GroupClient, GroupEvent, GroupSuite};
use std::sync::{Mutex, OnceLock};

struct Fixture {
    alice_client: GroupClient,
    bob_client: GroupClient,
    carol_client: GroupClient,
    alice: Group,
    bob: Group,
}

fn client() -> GroupClient {
    let mut r = rand_core::UnwrapErr(getrandom::SysRng);
    GroupClient::new(IdentityKeyPair::generate(&mut r), GroupSuite::default()).expect("client")
}

fn fixture() -> &'static Mutex<Fixture> {
    static F: OnceLock<Mutex<Fixture>> = OnceLock::new();
    F.get_or_init(|| {
        let (alice_client, bob_client, carol_client) = (client(), client(), client());
        let mut alice = Group::create(&alice_client).expect("create");
        let out = alice.add_unchecked(&alice_client, &[bob_client.key_package().expect("kp")]).expect("add");
        alice.merge_pending_commit(&alice_client).expect("merge");
        let bob = Group::join(&bob_client, &out.welcome.expect("welcome")).expect("join");
        Mutex::new(Fixture { alice_client, bob_client, carol_client, alice, bob })
    })
}

fuzz_target!(|data: &[u8]| {
    let mut guard = fixture().lock().unwrap_or_else(|e| e.into_inner());
    let f = &mut *guard;
    let _ = f.bob.process(&f.bob_client, data);
    let _ = Group::join(&f.carol_client, data);
    if f.alice.add_unchecked(&f.alice_client, &[data.to_vec()]).is_ok() {
        f.alice.discard_pending_commit(&f.alice_client).expect("discard");
    }
    let genuine = f.alice.encrypt(&f.alice_client, b"m").expect("encrypt");
    match f.bob.process(&f.bob_client, &genuine) {
        Ok(GroupEvent::Message { plaintext, .. }) => assert_eq!(plaintext, b"m"),
        other => panic!("the genuine message must still work: {other:?}"),
    }
});
