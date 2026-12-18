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
        let login = DeviceLogin::new(client.device_id()).unwrap();
        Self { client, login, group: None, cursor: 0 }
    }

    /// This device's authenticated connection to `ds` (registering its
    /// login on first use).
    pub fn conn<'a>(&self, ds: &'a mut MemoryDeliveryService) -> MemoryConnection<'a> {
        if !ds.is_registered(self.client.device_id()) {
            ds.register_device(&self.login).unwrap();
        }
        ds.connect(&self.login).unwrap()
    }

    pub fn publish(&self, ds: &mut MemoryDeliveryService) {
        ds.publish_key_package(self.client.identity(), self.client.key_package().unwrap()).unwrap();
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
        // The device signs up with the server before anyone can add it.
        if !ds.is_registered(self.client.device_id()) {
            ds.register_device(&self.login).unwrap();
        }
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
        let out = first[0].op(|g, c| g.add(c, &kps)).unwrap();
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
