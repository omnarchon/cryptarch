#![allow(dead_code, unreachable_pub, missing_docs, clippy::unwrap_used)]

use pqratchet::IdentityKeyPair;
use pqratchet_groups::*;

pub fn rng() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

/// One test member: device, group state and read cursor on the log.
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

    /// Sign this device up with `ds`, as a device does when it is created
    /// and before anyone can learn its id. Panics if someone else already
    /// registered the id: the helpers must never adopt a login they don't
    /// hold (re-review of #27, R-1).
    pub fn signup(&self, ds: &mut MemoryDeliveryService) {
        if ds.is_registered(self.client.device_id()) {
            assert!(ds.connect(&self.login).is_ok(), "device id registered by someone else");
        } else {
            ds.register_device(&self.login).unwrap();
        }
    }

    /// This device's authenticated connection to `ds` (signing up on first
    /// use).
    pub fn conn<'a>(&self, ds: &'a mut MemoryDeliveryService) -> MemoryConnection<'a> {
        self.signup(ds);
        ds.connect(&self.login).unwrap()
    }

    /// Sign up and publish a key package, through this device's own login.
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
        // The device signed up when it published its key package; make sure
        // the login on the server is really ours before it is added.
        self.signup(ds);
        ds.add_member(g.group_id(), self.client.device_id()).unwrap();
        // Everything in the log before the Welcome is already in the state.
        self.cursor = ds.log_len(g.group_id());
        self.group = Some(g);
    }

    /// Process every new message in the log; return the events.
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

/// Publish a key package made outside this crate (plain OpenMLS) through its
/// owner's own login, as the delivery service requires before it will deliver
/// a Welcome for it (SPEC §28.8 item 12). Returns the key package.
pub fn foreign(ds: &mut MemoryDeliveryService, owner: &pqratchet::IdentityKey, key_package: Vec<u8>) -> Vec<u8> {
    use rand_core::TryRng as _;
    let mut device = [0u8; 16];
    getrandom::SysRng.try_fill_bytes(&mut device).unwrap();
    let login = DeviceLogin::new(&device, owner).unwrap();
    ds.register_device(&login).unwrap();
    ds.connect(&login).unwrap().publish_key_package(owner, key_package.clone()).unwrap();
    key_package
}

pub fn texts(events: Vec<Result<GroupEvent>>) -> Vec<Vec<u8>> {
    events
        .into_iter()
        .filter_map(|e| match e.unwrap() {
            GroupEvent::Message { plaintext, .. } => Some(plaintext),
            _ => None,
        })
        .collect()
}

/// Make a group of `n` members, created by members[0], all added in one
/// commit, all joined.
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

pub fn assert_converged(ms: &[&Member]) {
    let auth = ms[0].group.as_ref().unwrap().epoch_authenticator();
    let epoch = ms[0].group.as_ref().unwrap().epoch();
    for m in ms {
        let g = m.group.as_ref().unwrap();
        assert_eq!(g.epoch(), epoch);
        assert_eq!(g.epoch_authenticator(), auth);
    }
}
