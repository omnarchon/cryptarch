//! Shared scaffolding: honest members on a MemoryDeliveryService, a rule-breaking plain-OpenMLS
//! member, a mutation engine and a tiny reporting layer.
#![allow(dead_code, unreachable_pub, clippy::unwrap_used)]

pub use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
pub use openmls::prelude::*;
pub use openmls_basic_credential::SignatureKeyPair;
pub use openmls_rust_crypto::OpenMlsRustCrypto;
pub use pqratchet::{IdentityKey, IdentityKeyPair};
pub use pqratchet_groups::group::MAX_PAST_EPOCHS;
pub use pqratchet_groups::*;
use std::sync::Mutex;

pub const SUITE: GroupSuite = GroupSuite::XWingMlDsa44;

pub fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}
pub fn cs() -> Ciphersuite {
    SUITE.ciphersuite()
}
pub fn caps() -> Capabilities {
    Capabilities::new(None, Some(&[cs()]), None, None, Some(&[credential::credential_type()]))
}

// ------------------------------------------------------------------ reporting
static LOG: Mutex<Vec<(String, String, String, String)>> = Mutex::new(Vec::new());
pub fn section(s: &str) {
    println!("\n=== {s}");
}
pub fn held(id: &str, msg: &str) {
    println!("  HELD     [{id}] {msg}");
    LOG.lock().unwrap().push(("HELD".into(), id.into(), String::new(), msg.into()));
}
pub fn finding(id: &str, sev: &str, msg: &str) {
    println!("  FINDING  [{id}] ({sev}) {msg}");
    LOG.lock().unwrap().push(("FINDING".into(), id.into(), sev.into(), msg.into()));
}
pub fn note(msg: &str) {
    println!("  note: {msg}");
}
pub fn summary() {
    let log = LOG.lock().unwrap();
    let f: Vec<_> = log.iter().filter(|l| l.0 == "FINDING").collect();
    println!("\n==== SUMMARY: {} held, {} findings ====", log.iter().filter(|l| l.0 == "HELD").count(), f.len());
    for l in f {
        println!("  [{}] ({}) {}", l.1, l.2, l.3);
    }
}

// ------------------------------------------------------------------ rng for mutations
pub struct Pick(u64);
impl Pick {
    pub fn new(s: u64) -> Self {
        Self(s | 1)
    }
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
}

pub fn mutate(seed: &[u8], p: &mut Pick) -> Vec<u8> {
    let mut b = seed.to_vec();
    for _ in 0..1 + p.below(3) {
        match p.below(9) {
            0 if !b.is_empty() => {
                let i = p.below(b.len().min(220).max(1));
                let i = if p.below(3) == 0 { p.below(b.len()) } else { i };
                b[i] ^= 1 << p.below(8);
            }
            1 if !b.is_empty() => {
                let i = p.below(b.len());
                b[i] = p.next() as u8;
            }
            2 => {
                let l = if p.below(2) == 0 { b.len().saturating_sub(1 + p.below(8)) } else { p.below(b.len() + 1) };
                b.truncate(l);
            }
            3 => {
                for _ in 0..1 + p.below(40) {
                    b.push(p.next() as u8);
                }
            }
            4 => {
                let at = p.below(b.len() + 1);
                let ins: Vec<u8> = (0..1 + p.below(24)).map(|_| p.next() as u8).collect();
                b.splice(at..at, ins);
            }
            5 if b.len() > 1 => {
                let at = p.below(b.len());
                let k = 1 + p.below((b.len() - at).min(48));
                b.drain(at..at + k);
            }
            6 if !b.is_empty() => {
                // overwrite a length-like field with an extreme value
                let w = [1usize, 2, 3, 4][p.below(4)];
                let at = p.below(b.len().min(300));
                let v = [0u64, 1, 0x7f, 0xff, 0xffff, 0xffffff, 0xffffffff][p.below(7)].to_be_bytes();
                for i in 0..w {
                    if at + i < b.len() {
                        b[at + i] = v[8 - w + i];
                    }
                }
            }
            7 if b.len() > 4 => {
                let at = p.below(b.len());
                let k = 1 + p.below((b.len() - at).min(64));
                let chunk = b[at..at + k].to_vec();
                let to = p.below(b.len());
                b.splice(to..to, chunk);
            }
            _ if !b.is_empty() => {
                let at = p.below(b.len().min(200));
                let k = 1 + p.below(32);
                for x in b.iter_mut().skip(at).take(k) {
                    *x = 0;
                }
            }
            _ => {}
        }
    }
    b
}

pub struct FuzzStats {
    pub name: String,
    pub n: u64,
    pub accepted: u64,
    pub accepted_mutated: u64,
    pub panics: u64,
    pub state_changed: u64,
}

/// `f(bytes)` returns (input_was_accepted, state_ok_afterwards). The genuine input is run first.
pub fn fuzz_target(
    name: &str,
    genuine: &[u8],
    iters: u64,
    p: &mut Pick,
    mut f: impl FnMut(&[u8]) -> (bool, bool),
) -> FuzzStats {
    let mut st = FuzzStats { name: name.into(), n: 0, accepted: 0, accepted_mutated: 0, panics: 0, state_changed: 0 };
    for _ in 0..iters {
        let input = mutate(genuine, p);
        if input == genuine {
            continue;
        }
        st.n += 1;
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&input))) {
            Ok((acc, ok)) => {
                if acc {
                    st.accepted += 1;
                    st.accepted_mutated += 1;
                    let _ = std::fs::write(format!("/private/tmp/claude-503/s/029317053447/scratchpad/groups-accepted-{}.bin", name.replace(' ', "_")), &input);
                } else if !ok {
                    st.state_changed += 1;
                }
            }
            Err(_) => {
                st.panics += 1;
                let _ = std::fs::write(format!("/private/tmp/claude-503/s/029317053447/scratchpad/groups-panic-{}.bin", name.replace(' ', "_")), &input);
            }
        }
    }
    st
}

pub fn snap(g: &mut Group) -> (u64, Vec<u8>, usize) {
    (g.epoch(), g.epoch_authenticator(), g.members().map(|m| m.len()).unwrap_or(usize::MAX))
}

// ------------------------------------------------------------------ honest members
pub struct Member {
    pub client: GroupClient,
    pub login: DeviceLogin,
    pub group: Option<Group>,
    pub cursor: usize,
}

impl Member {
    pub fn new(suite: GroupSuite) -> Self {
        let client = GroupClient::new(IdentityKeyPair::generate(&mut rng()), suite).unwrap();
        Self::with_client(client)
    }
    pub fn with_client(client: GroupClient) -> Self {
        let login = DeviceLogin::new(client.device_id(), client.identity()).unwrap();
        Self { client, login, group: None, cursor: 0 }
    }
    pub fn signup(&self, ds: &mut MemoryDeliveryService) {
        if ds.is_registered(self.client.device_id()) {
            assert!(ds.connect(&self.login).is_ok());
        } else {
            ds.register_device(&self.login).unwrap();
        }
    }
    pub fn conn<'a>(&self, ds: &'a mut MemoryDeliveryService) -> MemoryConnection<'a> {
        self.signup(ds);
        ds.connect(&self.login).unwrap()
    }
    pub fn publish(&self, ds: &mut MemoryDeliveryService) {
        self.conn(ds).publish_key_package(self.client.identity(), self.client.key_package().unwrap()).unwrap();
    }
    pub fn op<T>(&mut self, f: impl FnOnce(&mut Group, &GroupClient) -> T) -> T {
        f(self.group.as_mut().unwrap(), &self.client)
    }
    pub fn g(&mut self) -> &mut Group {
        self.group.as_mut().unwrap()
    }
    pub fn create(&mut self, ds: &MemoryDeliveryService) {
        let g = Group::create(&self.client).unwrap();
        self.cursor = ds.log_len(g.group_id());
        self.group = Some(g);
    }
    pub fn join(&mut self, ds: &mut MemoryDeliveryService) {
        let w = ds.fetch_welcome(self.client.identity()).expect("welcome");
        let g = Group::join(&self.client, &w).unwrap();
        self.signup(ds);
        ds.add_member(g.group_id(), self.client.device_id()).unwrap();
        self.cursor = ds.log_len(g.group_id());
        self.group = Some(g);
    }
    pub fn sync(&mut self, ds: &MemoryDeliveryService) -> Vec<Result<GroupEvent>> {
        let gid = self.group.as_ref().unwrap().group_id().to_vec();
        let msgs = ds.fetch(&gid, self.client.device_id(), &mut self.cursor);
        let g = self.group.as_mut().unwrap();
        msgs.iter().map(|m| g.process(&self.client, m)).collect()
    }
    pub fn send(&mut self, ds: &mut MemoryDeliveryService, text: &[u8]) {
        let ct = self.group.as_mut().unwrap().encrypt(&self.client, text).unwrap();
        let gid = self.group.as_ref().unwrap().group_id().to_vec();
        self.conn(ds).send(&gid, &ct).unwrap();
    }
    pub fn commit(&mut self, ds: &mut MemoryDeliveryService, out: &CommitOutput) -> CommitDecision {
        let mut conn = self.conn(ds);
        self.group.as_mut().unwrap().publish_commit(&self.client, &mut conn, out).unwrap()
    }
}

pub fn group_of(n: usize, suite: GroupSuite, ds: &mut MemoryDeliveryService) -> Vec<Member> {
    let mut ms: Vec<Member> = (0..n).map(|_| Member::new(suite)).collect();
    for m in &ms[1..] {
        m.publish(ds);
    }
    ms[0].create(ds);
    if n > 1 {
        let kps: Vec<Vec<u8>> = ms[1..].iter().map(|m| ds.fetch_key_package(m.client.identity()).unwrap()).collect();
        let (first, rest) = ms.split_at_mut(1);
        let out = first[0].op(|g, c| g.add_unchecked(c, &kps)).unwrap();
        assert_eq!(first[0].commit(ds, &out), CommitDecision::Accepted);
        for m in rest {
            m.join(ds);
        }
    }
    ms
}

// ------------------------------------------------------------------ a member using plain OpenMLS
/// Free to break the rules: uses only `credential::issue` from pqratchet-groups.
pub struct Plain {
    pub provider: OpenMlsRustCrypto,
    pub signer: SignatureKeyPair,
    pub cred: CredentialWithKey,
    pub group: Option<MlsGroup>,
    pub id: IdentityKeyPair,
}

impl Plain {
    /// Publish a key package of this plain client through its own login, as a
    /// delivery service that vets Welcomes requires (SPEC §28.8 item 12).
    pub fn published(&self, ds: &mut MemoryDeliveryService, kp: Vec<u8>) -> Vec<u8> {
        use rand_core::TryRng as _;
        let mut dev = [0u8; 16];
        getrandom::SysRng.try_fill_bytes(&mut dev).unwrap();
        let login = DeviceLogin::new(&dev, self.id.public()).unwrap();
        ds.register_device(&login).unwrap();
        ds.connect(&login).unwrap().publish_key_package(self.id.public(), kp.clone()).unwrap();
        kp
    }

    pub fn honest() -> Self {
        Self::issued(credential::now() + 3600)
    }
    pub fn issued(not_after: u64) -> Self {
        let id = IdentityKeyPair::generate(&mut rng());
        Self::for_identity(id, not_after)
    }
    pub fn for_identity(id: IdentityKeyPair, not_after: u64) -> Self {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(cs().signature_algorithm()).unwrap();
        signer.store(provider.storage()).unwrap();
        let cred = credential::issue(&id, cs().signature_algorithm(), signer.public(), not_after, &mut rng()).unwrap();
        let cred = CredentialWithKey { credential: cred, signature_key: signer.public().into() };
        Self { provider, signer, cred, group: None, id }
    }
    /// A member whose credential CLAIMS `target`'s identity but carries someone else's signature.
    pub fn with_fake_credential(target: &IdentityKey) -> Self {
        let mut me = Self::honest();
        let mut bytes = me.cred.credential.serialized_content().to_vec();
        let enc = target.to_bytes();
        bytes[9..9 + enc.len()].copy_from_slice(&enc);
        me.cred.credential = Credential::new(credential::credential_type(), bytes);
        me
    }
    pub fn g(&mut self) -> &mut MlsGroup {
        self.group.as_mut().unwrap()
    }
    pub fn key_package(&self, caps: Capabilities) -> Vec<u8> {
        let kp = KeyPackage::builder().leaf_node_capabilities(caps).build(cs(), &self.provider, &self.signer, self.cred.clone()).unwrap();
        MlsMessageOut::from(kp.key_package().clone()).tls_serialize_detached().unwrap()
    }
    pub fn join(&mut self, welcome: &[u8]) {
        let MlsMessageBodyIn::Welcome(w) = MlsMessageIn::tls_deserialize_exact(welcome).unwrap().extract() else { panic!() };
        let cfg = MlsGroupJoinConfig::builder().wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY).use_ratchet_tree_extension(true).build();
        self.group = Some(StagedWelcome::new_from_welcome(&self.provider, &cfg, w, None).unwrap().into_group(&self.provider).unwrap());
    }
    fn create_cfg(&self, id: &[u8], policy: WireFormatPolicy, required: bool) -> MlsGroup {
        let mut b = MlsGroupCreateConfig::builder().ciphersuite(cs()).wire_format_policy(policy).use_ratchet_tree_extension(true).capabilities(caps());
        if required {
            let req = Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(&[], &[], &[credential::credential_type()]));
            b = b.with_group_context_extensions(Extensions::single(req).unwrap());
        }
        MlsGroup::new_with_group_id(&self.provider, &self.signer, &b.build(), GroupId::from_slice(id), self.cred.clone()).unwrap()
    }
    pub fn create(&mut self, id: &[u8]) {
        self.group = Some(self.create_cfg(id, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY, true));
    }
    /// A group that lets handshake messages travel as plaintext.
    pub fn create_plaintext_ok(&mut self, id: &[u8]) {
        self.group = Some(self.create_cfg(id, MIXED_PLAINTEXT_WIRE_FORMAT_POLICY, true));
    }
    pub fn kps(&self, kps: &[Vec<u8>]) -> Vec<KeyPackage> {
        kps.iter()
            .map(|b| {
                let MlsMessageBodyIn::KeyPackage(k) = MlsMessageIn::tls_deserialize_exact(b.as_slice()).unwrap().extract() else { panic!() };
                k.validate(self.provider.crypto(), ProtocolVersion::Mls10).unwrap()
            })
            .collect()
    }
    /// Commit adding `kps`, merged locally. Returns (commit, welcome).
    pub fn add(&mut self, kps: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
        let kps = self.kps(kps);
        let (provider, signer) = (&self.provider, &self.signer);
        let g = self.group.as_mut().unwrap();
        let (c, w, _) = g.add_members(provider, signer, &kps).unwrap();
        g.merge_pending_commit(provider).unwrap();
        (c.tls_serialize_detached().unwrap(), w.tls_serialize_detached().unwrap())
    }
    pub fn remove(&mut self, leaf: LeafNodeIndex) -> Vec<u8> {
        let (provider, signer) = (&self.provider, &self.signer);
        let g = self.group.as_mut().unwrap();
        let (c, _, _) = g.remove_members(provider, signer, &[leaf]).unwrap();
        g.merge_pending_commit(provider).unwrap();
        c.tls_serialize_detached().unwrap()
    }
    pub fn encrypt(&mut self, m: &[u8]) -> Vec<u8> {
        let (provider, signer) = (&self.provider, &self.signer);
        self.group.as_mut().unwrap().create_message(provider, signer, m).unwrap().tls_serialize_detached().unwrap()
    }
    pub fn propose_remove(&mut self, leaf: LeafNodeIndex) -> Vec<u8> {
        let (provider, signer) = (&self.provider, &self.signer);
        let (msg, _) = self.group.as_mut().unwrap().propose_remove_member(provider, signer, leaf).unwrap();
        msg.tls_serialize_detached().unwrap()
    }
    pub fn propose_add(&mut self, kp: &[u8]) -> Vec<u8> {
        let kp = self.kps(&[kp.to_vec()]).remove(0);
        let (provider, signer) = (&self.provider, &self.signer);
        let (msg, _) = self.group.as_mut().unwrap().propose_add_member(provider, signer, &kp).unwrap();
        msg.tls_serialize_detached().unwrap()
    }
    /// Our own self-update commit, optionally swapping the credential on the same leaf key.
    pub fn update_commit(&mut self, new_cred: Option<CredentialWithKey>) -> Vec<u8> {
        let (provider, signer) = (&self.provider, &self.signer);
        let mut params = LeafNodeParameters::builder();
        if let Some(c) = new_cred {
            params = params.with_credential_with_key(c);
        }
        let g = self.group.as_mut().unwrap();
        let b = g.self_update(provider, signer, params.build()).unwrap();
        g.merge_pending_commit(provider).unwrap();
        b.into_commit().tls_serialize_detached().unwrap()
    }
    /// A credential for a DIFFERENT identity over this device's leaf key.
    pub fn credential_for(&self, other: &IdentityKeyPair, not_after: u64) -> CredentialWithKey {
        let c = credential::issue(other, cs().signature_algorithm(), self.signer.public(), not_after, &mut rng()).unwrap();
        CredentialWithKey { credential: c, signature_key: self.signer.public().into() }
    }
    pub fn decrypt_raw(&mut self, m: &[u8]) -> std::result::Result<Vec<u8>, String> {
        let pm = MlsMessageIn::tls_deserialize_exact(m).map_err(|e| format!("{e:?}"))?.try_into_protocol_message().map_err(|e| format!("{e:?}"))?;
        let provider = &self.provider;
        let g = self.group.as_mut().unwrap();
        match g.process_message(provider, pm).map_err(|e| format!("{e:?}"))?.into_content() {
            ProcessedMessageContent::ApplicationMessage(a) => Ok(a.into_bytes()),
            ProcessedMessageContent::StagedCommitMessage(sc) => {
                g.merge_staged_commit(provider, *sc).map_err(|e| format!("{e:?}"))?;
                Ok(Vec::new())
            }
            _ => Err("proposal".into()),
        }
    }
    pub fn leaf_of(&self, id: &IdentityKey) -> Option<LeafNodeIndex> {
        self.group.as_ref().unwrap().members().find_map(|m| {
            let v = credential::verify(&m.credential, cs().signature_algorithm(), &m.signature_key).ok()?;
            (&v.identity == id).then_some(m.index)
        })
    }
}
