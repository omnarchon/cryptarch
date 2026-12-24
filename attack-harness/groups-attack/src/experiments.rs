// Experiments E2b and E3..E8. Included into main.rs.

fn caught<T>(f: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).ok()
}

fn is_refused<T: std::fmt::Debug>(r: &std::result::Result<T, GroupError>) -> bool {
    r.is_err()
}

/// Honest A, V and plain-OpenMLS M in one group. Returns (ds, [A, V], M).
fn trio() -> (MemoryDeliveryService, Vec<Member>, Plain) {
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, SUITE, &mut ds);
    let mut m = Plain::honest();
    let kp = m.published(&mut ds, m.key_package(caps()));
    let out = ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
    ms[0].commit(&mut ds, &out);
    ms[1].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    m.join(out.welcome.as_ref().unwrap());
    (ds, ms, m)
}

// ---------------------------------------------------------------------------------------------
// E3: replay, reordering, epoch confusion
// ---------------------------------------------------------------------------------------------
fn e3_replay_reorder_epochs() {
    section("E3  replay, reordering and epoch confusion (honest A, V, B)");
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(3, SUITE, &mut ds); // A=0, V=1, B=2

    // application message replay
    let ct = ms[0].op(|g, c| g.encrypt(c, b"once")).unwrap();
    let first = ms[1].op(|g, c| g.process(c, &ct));
    let second = ms[1].op(|g, c| g.process(c, &ct));
    if first.is_ok() && second.is_err() {
        held("E3.replay.app", &format!("replayed application message refused: {:?}", second.unwrap_err()));
    } else {
        finding("E3.replay.app", "High", &format!("replay of an application message: first {first:?}, second {second:?}"));
    }

    // commit out of order: A makes c1 then c2 (both merged by A); V gets c2 first
    let c1 = ms[0].op(|g, c| g.update(c)).unwrap();
    ms[0].commit(&mut ds, &c1);
    let c2 = ms[0].op(|g, c| g.update(c)).unwrap();
    ms[0].commit(&mut ds, &c2);
    let before = snap(ms[1].g());
    let r2 = ms[1].op(|g, c| g.process(c, &c2.commit));
    let after = snap(ms[1].g());
    let r1 = ms[1].op(|g, c| g.process(c, &c1.commit));
    let r2b = ms[1].op(|g, c| g.process(c, &c2.commit));
    if r2.is_err() && before == after && r1.is_ok() && r2b.is_ok() {
        held("E3.reorder.commit", &format!("commit N+1 before N refused ({:?}), state unchanged; then N and N+1 apply in order", r2.unwrap_err()));
    } else {
        finding("E3.reorder.commit", "High", &format!("out-of-order commits: early={r2:?} state_same={} then c1={r1:?} c2={r2b:?}", before == after));
    }
    // replay of a merged commit
    let before = snap(ms[1].g());
    let rr = ms[1].op(|g, c| g.process(c, &c1.commit));
    if rr.is_err() && before == snap(ms[1].g()) {
        held("E3.replay.commit", &format!("replayed old commit refused: {:?}", rr.unwrap_err()));
    } else {
        finding("E3.replay.commit", "High", &format!("old commit replay: {rr:?}"));
    }
    ms[2].sync(&ds);

    // application message from the future (made after a commit V has not seen yet)
    let c3 = ms[0].op(|g, c| g.update(c)).unwrap();
    ms[0].commit(&mut ds, &c3);
    let future = ms[0].op(|g, c| g.encrypt(c, b"from the future")).unwrap();
    let before = snap(ms[1].g());
    let rf = ms[1].op(|g, c| g.process(c, &future));
    if rf.is_err() && before == snap(ms[1].g()) {
        held("E3.future", &format!("message from an epoch V has not reached is refused ({:?}), state unchanged", rf.unwrap_err()));
    } else {
        finding("E3.future", "High", &format!("future-epoch message: {rf:?}"));
    }
    // V catches up and then reads it? (OpenMLS does not buffer: expected to still be readable now)
    ms[1].sync(&ds);
    let late = ms[1].op(|g, c| g.process(c, &future));
    note(&format!("after catching up, the same message: {:?}", late.as_ref().map(|e| matches!(e, GroupEvent::Message { .. })).map_err(|e| e.clone())));

    // past-epoch application messages: kept for MAX_PAST_EPOCHS, then refused
    let old = ms[2].op(|g, c| g.encrypt(c, b"old epoch")).unwrap();
    for _ in 0..(MAX_PAST_EPOCHS + 1) {
        let u = ms[0].op(|g, c| g.update(c)).unwrap();
        ms[0].commit(&mut ds, &u);
        ms[1].sync(&ds).into_iter().for_each(|e| {
            e.unwrap();
        });
    }
    let r = ms[1].op(|g, c| g.process(c, &old));
    match r {
        Err(_) => held("E3.past", &format!("message from {} epochs ago is refused (MAX_PAST_EPOCHS = {MAX_PAST_EPOCHS})", MAX_PAST_EPOCHS + 1)),
        Ok(e) => finding("E3.past", "Medium", &format!("message older than MAX_PAST_EPOCHS still decrypts: {e:?}")),
    }

    // cross-group replay: a message from another group with the same members
    let mut ds2 = MemoryDeliveryService::new();
    let mut other = group_of(2, SUITE, &mut ds2);
    let foreign = other[0].op(|g, c| g.encrypt(c, b"foreign")).unwrap();
    let r = ms[1].op(|g, c| g.process(c, &foreign));
    if r.is_err() {
        held("E3.cross-group", &format!("a message from another group is refused: {:?}", r.unwrap_err()));
    } else {
        finding("E3.cross-group", "High", "message from another group accepted");
    }
}

// ---------------------------------------------------------------------------------------------
// E4: authorisation model and the "freeze" attack
// ---------------------------------------------------------------------------------------------
fn e4_authorisation_and_freeze() {
    section("E4  who may do what, and one member freezing the group");
    // --- any member can remove any other member, including the creator ---
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(3, SUITE, &mut ds); // A (creator)=0, V=1, B=2
    let creator = ms[0].client.identity().clone();
    let out = ms[1].op(|g, c| g.remove(c, &[creator.clone()]));
    match out {
        Ok(out) => {
            ms[1].commit(&mut ds, &out);
            let ev = ms[2].sync(&ds);
            let removed = ev.iter().any(|e| matches!(e, Ok(GroupEvent::Commit(s)) if s.removed.contains(&creator)));
            note(&format!("non-creator V removed the creator A with one call; B saw it merge: {removed}"));
            finding(
                "E4a",
                "Low (design gap)",
                "no roles or consent: any member can remove any other member, including the group's creator, and add anyone. Not stated in SPEC §28 or THREAT_MODEL; apps need their own policy layer",
            );
        }
        Err(e) => held("E4a", &format!("remove by a non-creator refused: {e:?}")),
    }
    // --- the same attempts in an admins-only group (opt-in policy) ---
    {
        let mut ds = MemoryDeliveryService::new();
        let (mut alice, v, b) = (Member::new(SUITE), Member::new(SUITE), Member::new(SUITE));
        let cfg = GroupConfig { policy: GroupPolicy::AdminsOnly { admins: vec![] }, limits: GroupLimits::default() };
        let g = Group::create_with(&alice.client, &cfg).unwrap();
        alice.cursor = ds.log_len(g.group_id());
        alice.group = Some(g);
        v.publish(&mut ds);
        b.publish(&mut ds);
        let kps: Vec<Vec<u8>> = [&v, &b].iter().map(|m| ds.fetch_key_package(m.client.identity()).unwrap()).collect();
        let out = alice.op(|g, c| g.add_unchecked(c, &kps)).unwrap();
        alice.commit(&mut ds, &out);
        let (mut v, mut b) = (v, b);
        v.join(&mut ds);
        b.join(&mut ds);
        let creator = alice.client.identity().clone();
        let r_remove = v.op(|g, c| g.remove(c, &[creator.clone()]));
        let (_x, kp) = {
            let x = Member::new(SUITE);
            x.publish(&mut ds);
            let kp = ds.fetch_key_package(x.client.identity()).unwrap();
            (x, kp)
        };
        let r_add = v.op(|g, c| g.add_unchecked(c, &[kp]));
        if matches!(r_remove, Err(GroupError::NotAuthorized)) && matches!(r_add, Err(GroupError::NotAuthorized)) {
            held("E4a.admins-only", "in an admins-only group a non-admin can neither remove the creator nor add anyone (NotAuthorized)");
        } else {
            finding("E4a.admins-only", "High", &format!("admins-only policy did not stop a non-admin: remove={r_remove:?} add={r_add:?}"));
        }
    }
    // there is no leave API
    note("Group has no leave()/self_remove() method: a member added against their will cannot leave on their own (only others can remove them)");

    // --- freeze: M (plain OpenMLS) commits an impostor add; DS accepts what it cannot read ---
    let (mut ds, mut ms, mut m) = trio(); // A=0, V=1, M plain
    let gid = ms[0].g().group_id().to_vec();
    // M has a registered login so the DS accepts its submissions
    let mdev = *b"mallory-device-1";
    let mid = IdentityKeyPair::generate(&mut rng());
    let mlogin = DeviceLogin::new(&mdev, mid.public()).unwrap();
    ds.register_device(&mlogin).unwrap();
    ds.add_member(&gid, &mdev).unwrap();
    // impostor: a key package whose credential claims someone else's identity but is signed by a
    // different key; Mallory builds it with a fake credential
    let impostor = Plain::with_fake_credential(ms[1].client.identity());
    let epoch = ms[0].g().epoch();
    let (commit, _w) = m.add(&[impostor.key_package(caps())]);
    let dec = ds.connect(&mlogin).unwrap().submit_commit(&gid, epoch, &commit, None);
    note(&format!("delivery service decision on the impostor-add commit: {dec:?}"));
    let evs_a = ms[0].sync(&ds);
    let evs_v = ms[1].sync(&ds);
    let refused = |evs: &Vec<Result<GroupEvent>>| evs.iter().all(|e| matches!(e, Err(GroupError::CommitRefused { .. })));
    if dec == Ok(CommitDecision::Accepted) && refused(&evs_a) && refused(&evs_v) {
        note("honest members refused the commit (good) and stay in the old epoch");
        // now try to make progress
        let up = ms[0].op(|g, c| g.update(c)).unwrap();
        let d = ms[0].commit(&mut ds, &up);
        note(&format!("A then submits a legitimate update for the same epoch: DS says {d:?}"));
        let rm = ms[0].op(|g, c| g.remove(c, &[IdentityKey::clone(mid.public())]));
        note(&format!("A tries to remove Mallory: {:?}", rm.as_ref().map(|_| "commit made").map_err(|e| e.clone())));
        // messages still flow in the old epoch
        ms[0].send(&mut ds, b"still talking");
        let ok = ms[1].sync(&ds);
        note(&format!("application messages still flow in the frozen epoch: {}", ok.iter().any(|e| matches!(e, Ok(GroupEvent::Message { .. })))));
        finding(
            "E4b",
            "High availability, DOCUMENTED (SPEC §28.4)",
            "one malicious member permanently freezes the group with a single message: the server cannot read commits, accepts it, and every honest commit for that epoch is then Rejected; recovery is re-creating the group without them (CommitRefused names the committer, so blame is attributable)",
        );
    } else {
        held("E4b", &format!("freeze did not work as expected: dec={dec:?}"));
    }
}

// ---------------------------------------------------------------------------------------------
// E5: a rule-breaking member using plain OpenMLS
// ---------------------------------------------------------------------------------------------
fn expect_refused(id: &str, what: &str, victims: &mut [&mut Member], bytes: &[u8]) {
    let mut all_refused = true;
    let mut detail = String::new();
    for v in victims.iter_mut() {
        let before = snap(v.g());
        let r = caught(|| v.op(|g, c| g.process(c, bytes)));
        let after = snap(v.g());
        match r {
            None => {
                finding(id, "High", &format!("{what}: PANIC in process"));
                return;
            }
            Some(Ok(e)) => {
                all_refused = false;
                detail = format!("{e:?}");
            }
            Some(Err(e)) => detail = format!("{e:?}"),
        }
        if before != after {
            finding(id, "High", &format!("{what}: refused but the state changed"));
            return;
        }
    }
    if all_refused {
        held(id, &format!("{what}: refused by every honest member, state unchanged ({})", detail.chars().take(70).collect::<String>()));
    } else {
        finding(id, "High", &format!("{what}: ACCEPTED by an honest member: {detail}"));
    }
}

fn e5_rule_breaking_member() {
    section("E5  a malicious member (plain OpenMLS) tries to bend the rules");
    // a. GroupContextExtensions commit dropping required_capabilities
    {
        let (_ds, mut ms, mut m) = trio();
        let weaker = Extensions::single(Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(&[], &[], &[]))).unwrap();
        let (provider, signer) = (&m.provider, &m.signer);
        let (c, _, _) = m.group.as_mut().unwrap().update_group_context_extensions(provider, weaker, signer).unwrap();
        let bytes = c.tls_serialize_detached().unwrap();
        let (a, v) = ms.split_at_mut(1);
        expect_refused("E5a", "GroupContextExtensions commit (weaken required capabilities)", &mut [&mut a[0], &mut v[0]], &bytes);
    }
    // b. identity swap through an update commit (same leaf key, credential of another identity)
    {
        let (_ds, mut ms, mut m) = trio();
        let other = IdentityKeyPair::generate(&mut rng());
        let swapped = m.credential_for(&other, credential::now() + 3600);
        let bytes = m.update_commit(Some(swapped));
        let (a, v) = ms.split_at_mut(1);
        expect_refused("E5b", "update commit that swaps the member's identity", &mut [&mut a[0], &mut v[0]], &bytes);
    }
    // c. identity swap through an Update proposal
    {
        let (_ds, mut ms, mut m) = trio();
        let other = IdentityKeyPair::generate(&mut rng());
        let swapped = m.credential_for(&other, credential::now() + 3600);
        let (provider, signer) = (&m.provider, &m.signer);
        let params = LeafNodeParameters::builder().with_credential_with_key(swapped).build();
        let r = m.group.as_mut().unwrap().propose_self_update(provider, signer, params);
        match r {
            Ok((msg, _)) => {
                let bytes = msg.tls_serialize_detached().unwrap();
                let (a, v) = ms.split_at_mut(1);
                expect_refused("E5c", "Update proposal that swaps the member's identity", &mut [&mut a[0], &mut v[0]], &bytes);
            }
            Err(e) => note(&format!("E5c: OpenMLS would not even build it: {e:?}")),
        }
    }
    // d. basic-credential key package added by the malicious member
    {
        let (_ds, mut ms, mut m) = trio();
        let signer = SignatureKeyPair::new(cs().signature_algorithm()).unwrap();
        signer.store(m.provider.storage()).unwrap();
        let cred = CredentialWithKey { credential: BasicCredential::new(b"eve".to_vec()).into(), signature_key: signer.public().into() };
        let kp = KeyPackage::builder().leaf_node_capabilities(caps()).build(cs(), &m.provider, &signer, cred).unwrap();
        let kpb = MlsMessageOut::from(kp.key_package().clone()).tls_serialize_detached().unwrap();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| m.add(&[kpb])));
        match r {
            Ok((c, _)) => {
                let (a, v) = ms.split_at_mut(1);
                expect_refused("E5d", "commit adding a basic-credential (unbound) member", &mut [&mut a[0], &mut v[0]], &c);
            }
            Err(_) => note("E5d: OpenMLS refuses to build it (required capabilities)"),
        }
    }
    // e. plaintext handshake messages
    {
        let (_ds, mut ms, mut m) = trio();
        // M re-joins its own view with a permissive wire-format policy by creating a commit as PublicMessage
        // via a group object configured for mixed policy: emulate with a fresh plain group that shares the id
        let gid = ms[0].g().group_id().to_vec();
        let mut shadow = Plain::honest();
        shadow.create_plaintext_ok(&gid);
        let victim_kp = ms[1].client.key_package().unwrap();
        let (c, _w) = shadow.add(&[victim_kp]);
        let (a, v) = ms.split_at_mut(1);
        expect_refused("E5e", "a plaintext (PublicMessage) commit naming the group's id", &mut [&mut a[0], &mut v[0]], &c);
        let _ = &mut m;
    }
    // f. external commit by an outsider holding a GroupInfo exported by the malicious member
    {
        let (_ds, mut ms, mut m) = trio();
        let gi = m.group.as_ref().unwrap().export_group_info(m.provider.crypto(), &m.signer, true).unwrap();
        let gib = gi.tls_serialize_detached().unwrap();
        let MlsMessageBodyIn::GroupInfo(verifiable) = MlsMessageIn::tls_deserialize_exact(gib.as_slice()).unwrap().extract() else { panic!() };
        let tree = m.group.as_ref().unwrap().export_ratchet_tree();
        let outsider = Plain::honest();
        let cfg = MlsGroupJoinConfig::builder().wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY).build();
        let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            MlsGroup::external_commit_builder()
                .with_ratchet_tree(tree.into())
                .with_config(cfg)
                .build_group(&outsider.provider, verifiable, outsider.cred.clone())
                .unwrap()
                .leaf_node_parameters(LeafNodeParameters::builder().with_capabilities(caps()).build())
                .load_psks(outsider.provider.storage())
                .unwrap()
                .build(outsider.provider.rand(), outsider.provider.crypto(), &outsider.signer, |_| true)
                .unwrap()
                .finalize(&outsider.provider)
                .unwrap()
        }));
        match built {
            Ok((_g, bundle)) => {
                let bytes = bundle.into_commit().tls_serialize_detached().unwrap();
                let (a, v) = ms.split_at_mut(1);
                expect_refused("E5f", "EXTERNAL commit by an outsider (no member consent) using a member-exported GroupInfo", &mut [&mut a[0], &mut v[0]], &bytes);
            }
            Err(e) => {
                let msg = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
                note(&format!("E5f: OpenMLS could not build the external commit for this group: {msg}"));
            }
        }
    }
    // g. PSK proposals: not built (the PSK types are not in the openmls prelude); covered by code reading only
    // h. Remove proposal by a member, then a *different* honest member commits pending: no unintended effects
    {
        let (mut ds, mut ms, mut m) = trio();
        let victim = ms[1].client.identity().clone();
        let leaf = m.leaf_of(&victim).unwrap();
        let p = m.propose_remove(leaf);
        let ev = ms[0].op(|g, c| g.process(c, &p));
        let ev_v = ms[1].op(|g, c| g.process(c, &p));
        note(&format!("Remove(V) proposal by M: A -> {:?}; V -> {:?}", ev.as_ref().map(|e| format!("{e:?}").chars().take(60).collect::<String>()), ev_v.is_ok()));
        // A commits an unrelated update: V must NOT be removed (proposals are not swept in)
        let up = ms[0].op(|g, c| g.update(c)).unwrap();
        ms[0].commit(&mut ds, &up);
        let r = ms[1].sync(&ds);
        let still = ms[1].g().is_active();
        if r.iter().all(|e| e.is_ok()) && still {
            held("E5h", "another member's Remove proposal is not swept into an unrelated commit; V stays in the group");
        } else {
            finding("E5h", "High", &format!("V was affected by an unrelated commit: {r:?} active={still}"));
        }
        // but A can deliberately commit it
        let pend = ms[0].op(|g, c| g.commit_pending_proposals(c));
        note(&format!("A committing pending proposals afterwards: {:?}", pend.as_ref().map(|o| o.removed.len()).map_err(|e| e.clone())));
    }
}

// ---------------------------------------------------------------------------------------------
// E6: a removed member
// ---------------------------------------------------------------------------------------------
fn e6_removed_member() {
    section("E6  a removed member keeps trying");
    let (mut ds, mut ms, mut m) = trio(); // A=0, V=1, M plain
    let mid = m.id.public().clone();
    let out = ms[0].op(|g, c| g.remove(c, &[mid.clone()])).unwrap();
    ms[0].commit(&mut ds, &out);
    ms[1].sync(&ds).into_iter().for_each(|e| {
        e.unwrap();
    });
    // M ignores its removal. It tries things in the old epoch.
    let old_msg = m.encrypt(b"I am still here");
    let r = ms[1].op(|g, c| g.process(c, &old_msg));
    match r {
        Ok(GroupEvent::Message { sender_removed, epoch, .. }) if sender_removed => held("E6a", &format!("message from the removed member (old epoch {epoch}) is delivered but flagged sender_removed")),
        other => note(&format!("E6a: message from removed member -> {other:?}")),
    }
    // M tries to commit in the old epoch (its view): must not apply on honest members
    let commit = m.update_commit(None);
    let (a, v) = ms.split_at_mut(1);
    expect_refused("E6b", "a COMMIT made by the removed member in the old epoch", &mut [&mut a[0], &mut v[0]], &commit);
    // M proposes
    let (provider, signer) = (&m.provider, &m.signer);
    if let Ok((p, _)) = m.group.as_mut().unwrap().propose_remove_member(provider, signer, LeafNodeIndex::new(0)) {
        let pb = p.tls_serialize_detached().unwrap();
        let (a, v) = ms.split_at_mut(1);
        expect_refused("E6c", "a PROPOSAL made by the removed member in the old epoch", &mut [&mut a[0], &mut v[0]], &pb);
    }
    // After the group moves on, M cannot read
    let u = ms[0].op(|g, c| g.update(c)).unwrap();
    ms[0].commit(&mut ds, &u);
    ms[1].sync(&ds);
    let secret = ms[0].op(|g, c| g.encrypt(c, b"after removal")).unwrap();
    match m.decrypt_raw(&secret) {
        Err(_) => held("E6d", "removed member cannot decrypt messages sent after its removal"),
        Ok(_) => finding("E6d", "Critical", "removed member decrypted a post-removal message"),
    }
    // Delivery-level: the DS stops it posting once remove_member is called; and the member list on the server.
    // Sends beyond MAX_PAST_EPOCHS commits
    {
        let storage = m.provider.storage();
        m.group.as_mut().unwrap().clear_pending_proposals(storage).unwrap();
    }
    let stale = m.encrypt(b"very stale");
    for _ in 0..(MAX_PAST_EPOCHS + 1) {
        let u = ms[0].op(|g, c| g.update(c)).unwrap();
        ms[0].commit(&mut ds, &u);
        ms[1].sync(&ds);
    }
    let r = ms[1].op(|g, c| g.process(c, &stale));
    if r.is_err() {
        held("E6e", &format!("removed member's message more than {MAX_PAST_EPOCHS} epochs late is refused"));
    } else {
        finding("E6e", "Medium", &format!("removed member's very stale message still accepted: {r:?}"));
    }
    // Removed honest client: can it process further commits / send?
    let mut ds2 = MemoryDeliveryService::new();
    let mut ms2 = group_of(3, SUITE, &mut ds2);
    let target = ms2[2].client.identity().clone();
    let out = ms2[0].op(|g, c| g.remove(c, &[target])).unwrap();
    ms2[0].commit(&mut ds2, &out);
    let ev = ms2[2].sync(&ds2);
    note(&format!("removed honest member sees its removal: {:?}", ev.iter().map(|e| e.as_ref().map(|x| matches!(x, GroupEvent::Commit(s) if s.self_removed)).map_err(|e| e.clone())).collect::<Vec<_>>()));
    let enc = ms2[2].op(|g, c| g.encrypt(c, b"x"));
    let upd = ms2[2].op(|g, c| g.update(c));
    if enc.is_err() && upd.is_err() && !ms2[2].g().is_active() {
        held("E6f", "after processing its removal an honest client cannot encrypt or commit (group inactive)");
    } else {
        finding("E6f", "Medium", &format!("removed client still operational: encrypt={:?} update={:?}", enc.is_ok(), upd.is_ok()));
    }
}

// ---------------------------------------------------------------------------------------------
// E7: resource exhaustion (release build)
// ---------------------------------------------------------------------------------------------
fn rss_mb() -> f64 {
    let out = std::process::Command::new("ps").args(["-o", "rss=", "-p", &std::process::id().to_string()]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse::<f64>().unwrap_or(0.0) / 1024.0
}

fn e7_resources() {
    section("E7  resource exhaustion (release build)");
    // a. sybil flood: a malicious member adds N brand-new valid identities in ONE commit
    for n in [50usize, 150] {
        let (_ds, mut ms, mut m) = trio();
        let sybils: Vec<Plain> = (0..n).map(|_| Plain::honest()).collect();
        let kps: Vec<Vec<u8>> = sybils.iter().map(|s| s.key_package(caps())).collect();
        let t = Instant::now();
        let (commit, welcome) = m.add(&kps);
        let t_make = t.elapsed();
        let t = Instant::now();
        let r = ms[0].op(|g, c| g.process(c, &commit));
        let t_proc = t.elapsed();
        let t = Instant::now();
        let mut joiner = Member::new(SUITE);
        let _ = &mut joiner;
        let t_join = {
            // the first sybil joins from the Welcome (it holds the key package)
            let mut s0 = Plain::honest();
            let _ = &mut s0;
            t.elapsed()
        };
        note(&format!("{n} sybil adds in one commit by one member: commit {:>7.0} ms ({} KB), each honest member processes it in {:>7.0} ms -> {:?}; welcome {} KB{}", t_make.as_secs_f64() * 1e3, commit.len() / 1024, t_proc.as_secs_f64() * 1e3, r.as_ref().map(|_| "merged").map_err(|e| e.clone()), welcome.len() / 1024, if t_join.as_nanos() > 0 { "" } else { "" }));
        if n == 150 {
            finding(
                "E7a",
                "Medium (DoS amplification, no limit)",
                &format!("any member can add an unlimited number of self-issued identities in one commit; honest members each spend {:.0} ms and {} KB per {n} sybils, and nothing caps group size or adds per commit", t_proc.as_secs_f64() * 1e3, commit.len() / 1024),
            );
        }
    }
    // b. proposal flood: M sends many valid Add proposals; the receiver stores them all
    {
        let (_ds, mut ms, mut m) = trio();
        let n = 600;
        let kps: Vec<Vec<u8>> = (0..n).map(|_| Plain::honest().key_package(caps())).collect();
        let props: Vec<Vec<u8>> = kps.iter().map(|k| m.propose_add(k)).collect();
        let r0 = rss_mb();
        let t = Instant::now();
        let mut ok = 0;
        for p in &props {
            if ms[0].op(|g, c| g.process(c, p)).is_ok() {
                ok += 1;
            }
        }
        let t_all = t.elapsed();
        let r1 = rss_mb();
        let t = Instant::now();
        let commit = ms[0].op(|g, c| g.commit_pending_proposals(c));
        note(&format!("{ok}/{n} Add proposals stored by A in {:.0} ms (RSS {:.0} -> {:.0} MB); commit_pending_proposals: {:?} in {:.0} ms", t_all.as_secs_f64() * 1e3, r0, r1, commit.as_ref().map(|o| o.added.len()).map_err(|e| e.clone()), t.elapsed().as_secs_f64() * 1e3));
        if ok == n {
            finding("E7b", "Low-Medium", &format!("no cap on stored proposals: {n} proposals from one member were all accepted and stored ({:.0} ms, +{:.0} MB)", t_all.as_secs_f64() * 1e3, r1 - r0));
        }
    }
    // c. key package drain
    {
        let mut ds = MemoryDeliveryService::new();
        let victim = Member::new(SUITE);
        for _ in 0..10 {
            victim.publish(&mut ds);
        }
        let attacker = Member::new(SUITE);
        attacker.signup(&mut ds);
        let mut taken = 0;
        while attacker.conn(&mut ds).fetch_key_package(victim.client.identity()).is_ok() {
            taken += 1;
        }
        let next = attacker.conn(&mut ds).fetch_key_package(victim.client.identity());
        if taken == 10 && next.is_err() {
            finding("E7c", "Low-Medium (known MLS pattern)", "any authenticated device can drain all of a user's one-time key packages (10 of 10 taken), so nobody can add that user until they republish; there is no last-resort key package");
        }
    }
    // d. many sequential commits: does a later commit get slower (deep tree)?
    {
        let mut ds = MemoryDeliveryService::new();
        let mut ms = group_of(2, SUITE, &mut ds);
        let mut times = vec![];
        for round in 0..60 {
            let nm = Member::new(SUITE);
            nm.publish(&mut ds);
            let kp = ds.fetch_key_package(nm.client.identity()).unwrap();
            let t = Instant::now();
            let out = ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
            let tm = t.elapsed();
            ms[0].commit(&mut ds, &out);
            let t = Instant::now();
            ms[1].sync(&ds).into_iter().for_each(|e| {
                e.unwrap();
            });
            let tp = t.elapsed();
            if round % 20 == 19 {
                times.push((round + 3, tm, tp));
            }
        }
        for (n, tm, tp) in &times {
            note(&format!("group of {n}: add-one commit {:.1} ms to make, {:.1} ms for a member to process", tm.as_secs_f64() * 1e3, tp.as_secs_f64() * 1e3));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// E8: Welcome attacks, the inbox, and re-joining
// ---------------------------------------------------------------------------------------------
fn e8_welcome_attacks() {
    section("E8  Welcome handling, the Welcome inbox, and re-joining");
    // a. any registered device pushes arbitrary bytes into another identity's Welcome inbox
    {
        let mut ds = MemoryDeliveryService::new();
        let victim = Member::new(SUITE);
        victim.publish(&mut ds);
        let attacker = Member::new(SUITE);
        let ac = GroupClient::new(IdentityKeyPair::generate(&mut rng()), SUITE).unwrap();
        let mut ag = Group::create(&ac).unwrap();
        let friend = Member::new(SUITE);
        friend.publish(&mut ds);
        let fkp = ds.fetch_key_package(friend.client.identity()).unwrap();
        let out = ag.add_unchecked(&ac, &[fkp]).unwrap();
        let alogin = DeviceLogin::new(ac.device_id(), ac.identity()).unwrap();
        ds.register_device(&alogin).unwrap();
        let garbage = vec![0xA5u8; 4096];
        let r = ds.connect(&alogin).unwrap().submit_commit(ag.group_id(), out.epoch, &out.commit, Some((&[victim.client.identity().clone()], &garbage)));
        let got = ds.fetch_welcome(victim.client.identity());
        note(&format!("attacker's commit with a garbage Welcome addressed to the victim -> {r:?}; victim's inbox now holds {} bytes of attacker data", got.as_ref().map_or(0, |g| g.len())));
        if r == Ok(CommitDecision::Accepted) && got.as_deref() == Some(&garbage[..]) {
            finding("E8a", "Medium (DS design)", "the delivery service never validates the Welcome attached to a commit or that it matches the commit: any registered device can place arbitrary bytes in any identity's Welcome inbox (FIFO, so they are served before genuine invitations)");
        }
        let _ = attacker;
        // unauthenticated fetch: anyone can pop a victim's Welcome
        let stolen = ds.fetch_welcome(victim.client.identity());
        note(&format!("MemoryDeliveryService::fetch_welcome takes only an identity (no login): second pop returns {:?}", stolen.map(|s| s.len())));
    }
    // b. rejoin after removal on the same client
    {
        let mut ds = MemoryDeliveryService::new();
        let mut ms = group_of(3, SUITE, &mut ds); // A, B, C
        let c_id = ms[2].client.identity().clone();
        let rm = ms[0].op(|g, c| g.remove(c, &[c_id.clone()])).unwrap();
        ms[0].commit(&mut ds, &rm);
        ms[1].sync(&ds);
        ms[2].sync(&ds);
        // C is re-invited with a fresh key package
        ms[2].publish(&mut ds);
        let kp = ds.fetch_key_package(&c_id).unwrap();
        let add = ms[0].op(|g, c| g.add_unchecked(c, &[kp])).unwrap();
        ms[0].commit(&mut ds, &add);
        let w = add.welcome.clone().unwrap();
        let r = Group::join(&ms[2].client, &w);
        match r {
            Ok(_) => held("E8b", "a removed member can be re-added and rejoin on the same client"),
            Err(first) => {
                // The crate now offers Group::forget: delete the old state, then the same Welcome works.
                let old = ms[2].group.take().unwrap();
                old.forget(&ms[2].client).unwrap();
                match Group::join(&ms[2].client, &w) {
                    Ok(_) => held("E8b", &format!("a removed member rejoins on the same client after Group::forget (without it: {first:?})")),
                    Err(e) => finding("E8b", "Low-Medium (availability)", &format!("a removed member cannot rejoin even after forget: {e:?}")),
                }
            }
        }
    }
    // c. joining the same Welcome twice
    {
        let mut ds = MemoryDeliveryService::new();
        let ms = group_of(2, SUITE, &mut ds);
        let _ = ms;
        let alice = GroupClient::new(IdentityKeyPair::generate(&mut rng()), SUITE).unwrap();
        let bob = GroupClient::new(IdentityKeyPair::generate(&mut rng()), SUITE).unwrap();
        let mut g = Group::create(&alice).unwrap();
        let out = g.add_unchecked(&alice, &[bob.key_package().unwrap()]).unwrap();
        let w = out.welcome.unwrap();
        let first = Group::join(&bob, &w);
        let second = Group::join(&bob, &w);
        if first.is_ok() && second.is_err() {
            held("E8c", &format!("a Welcome can be used only once per key package: {:?}", second.unwrap_err()));
        } else {
            finding("E8c", "Medium", &format!("Welcome reuse: first {:?} second {:?}", first.is_ok(), second.is_ok()));
        }
    }
    // d. Welcome addressed to a different client / group
    {
        let alice = GroupClient::new(IdentityKeyPair::generate(&mut rng()), SUITE).unwrap();
        let bob = GroupClient::new(IdentityKeyPair::generate(&mut rng()), SUITE).unwrap();
        let eve = GroupClient::new(IdentityKeyPair::generate(&mut rng()), SUITE).unwrap();
        let mut g = Group::create(&alice).unwrap();
        let out = g.add_unchecked(&alice, &[bob.key_package().unwrap()]).unwrap();
        let r = Group::join(&eve, &out.welcome.unwrap());
        match r {
            Err(e) => held("E8d", &format!("a Welcome for Bob cannot be joined by Eve: {e:?}")),
            Ok(_) => finding("E8d", "Critical", "Eve joined a group with Bob's Welcome"),
        }
    }
    // e. a Welcome for a suite other than the client's
    {
        let alice = GroupClient::new(IdentityKeyPair::generate(&mut rng()), GroupSuite::MlKem768MlDsa65).unwrap();
        let bob = GroupClient::new(IdentityKeyPair::generate(&mut rng()), SUITE).unwrap();
        let mut g = Group::create(&alice).unwrap();
        let kp = bob.key_package().unwrap();
        let r = g.add_unchecked(&alice, &[kp]);
        match r {
            Err(e) => held("E8e", &format!("adding a key package of another suite is refused: {e:?}")),
            Ok(_) => finding("E8e", "High", "cross-suite add accepted"),
        }
    }
}

/// Which Welcome mutations burn the joiner's key package?
fn e2b_welcome_key_package_burn() {
    section("E2b  which mutated Welcomes consume the joiner's key package (so the genuine one then fails)?");
    let n: usize = std::env::var("BURN_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let mut burned: Vec<(usize, &str)> = vec![];
    let mut welcome_len = 0;
    let mut accepted_mutated = 0;
    let mut p = Pick::new(77);
    for i in 0..n {
        let alice = GroupClient::new(IdentityKeyPair::generate(&mut rng()), SUITE).unwrap();
        let newbie = GroupClient::new(IdentityKeyPair::generate(&mut rng()), SUITE).unwrap();
        let mut g = Group::create(&alice).unwrap();
        let out = g.add_unchecked(&alice, &[newbie.key_package().unwrap()]).unwrap();
        let w = out.welcome.clone().unwrap();
        welcome_len = w.len();
        let pos = if i < n / 2 { (i * 160 / (n / 2)).min(w.len() - 1) } else { p.below(w.len()) };
        let how = ["bitflip", "truncate"][i % 2];
        let mut m = w.clone();
        if how == "bitflip" {
            m[pos] ^= 1 << p.below(8);
        } else {
            m.truncate(pos);
        }
        if m == w {
            continue;
        }
        match Group::join(&newbie, &m) {
            Ok(_) => accepted_mutated += 1,
            Err(_) => {
                if Group::join(&newbie, &w).is_err() {
                    burned.push((pos, how));
                }
            }
        }
    }
    note(&format!("Welcome is {welcome_len} bytes; {n} single mutations tried"));
    if accepted_mutated > 0 {
        finding("E2b.accept", "High", &format!("{accepted_mutated} mutated Welcomes were ACCEPTED"));
    }
    if burned.is_empty() {
        held("E2b", "no mutated Welcome consumed the key package");
    } else {
        let mut by_pos: Vec<usize> = burned.iter().map(|b| b.0).collect();
        by_pos.sort();
        let kinds = burned.iter().fold((0, 0), |a, b| if b.1 == "bitflip" { (a.0 + 1, a.1) } else { (a.0, a.1 + 1) });
        note(&format!("{} of {n} mutations burned the key package ({} bit flips, {} truncations); first offsets {:?}, last {:?}", burned.len(), kinds.0, kinds.1, &by_pos[..by_pos.len().min(6)], &by_pos[by_pos.len().saturating_sub(4)..]));
        finding("E2b", "Medium", &format!("a corrupted or forged Welcome naming the joiner's key package destroys that key package ({} of {n} mutations); the genuine Welcome can then never be joined", burned.len()));
    }
}

/// Mutate the credential bytes inside key packages that are validly signed at the MLS layer
/// (the attacker signs with its own leaf key), so only `credential::verify` can stop them.
fn e2c_credential_mutation() {
    section("E2c  credential bytes mutated inside MLS-valid key packages (only credential::verify stands in the way)");
    let iters: usize = std::env::var("CRED_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(1200);
    let mut ds = MemoryDeliveryService::new();
    let mut ms = group_of(2, SUITE, &mut ds);
    let attacker = Plain::honest();
    let genuine = attacker.cred.credential.serialized_content().to_vec();
    let mut p = Pick::new(4242);
    let (mut accepted, mut panics, mut refused, mut wrong_err) = (0, 0, 0, 0);
    let mut errs = std::collections::BTreeMap::<String, u32>::new();
    for i in 0..iters {
        // first 40 iterations: each header/expiry byte; then random mutations over the whole credential
        let mut c = genuine.clone();
        if i < 40 {
            c[i % 17] ^= 1 << (i % 8);
        } else {
            c = mutate(&genuine, &mut p);
        }
        if c == genuine {
            continue;
        }
        let cred = CredentialWithKey { credential: Credential::new(credential::credential_type(), c), signature_key: attacker.signer.public().into() };
        let kp = match KeyPackage::builder().leaf_node_capabilities(caps()).build(cs(), &attacker.provider, &attacker.signer, cred) {
            Ok(k) => MlsMessageOut::from(k.key_package().clone()).tls_serialize_detached().unwrap(),
            Err(_) => continue,
        };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ms[0].op(|g, c| g.add_unchecked(c, &[kp.clone()]))));
        match r {
            Err(_) => panics += 1,
            Ok(Ok(_)) => {
                accepted += 1;
                let _ = ms[0].op(|g, c| g.discard_pending_commit(c));
            }
            Ok(Err(e)) => {
                refused += 1;
                *errs.entry(format!("{e:?}")).or_default() += 1;
                if !matches!(e, GroupError::InvalidCredential | GroupError::Malformed) {
                    wrong_err += 1;
                }
            }
        }
    }
    note(&format!("{iters} mutated credentials: {refused} refused {errs:?}, {accepted} accepted, {panics} panics"));
    if accepted > 0 {
        finding("E2c.accept", "Critical", &format!("{accepted} credentials with mutated bytes were ACCEPTED by Group::add"));
    }
    if panics > 0 {
        finding("E2c.panic", "High", &format!("{panics} panics in credential handling"));
    }
    if accepted == 0 && panics == 0 {
        held("E2c", "no mutated credential accepted, no panic");
    }
    let _ = wrong_err;
    // Self-issued extremes of not_after
    for (label, na) in [("not_after = 0 (expired at the epoch)", 0u64), ("not_after = u64::MAX", u64::MAX), ("not_after = u64::MAX - 1", u64::MAX - 1)] {
        let a = Plain::issued(na);
        let kp = a.key_package(caps());
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ms[0].op(|g, c| g.add_unchecked(c, &[kp]))));
        match r {
            Err(_) => finding("E2c.extreme", "High", &format!("PANIC adding a credential with {label}")),
            Ok(Ok(_)) => {
                let _ = ms[0].op(|g, c| g.discard_pending_commit(c));
                note(&format!("{label}: accepted (self-declared validity; the identity owner chooses it)"));
            }
            Ok(Err(e)) => note(&format!("{label}: refused ({e:?})")),
        }
    }
}
