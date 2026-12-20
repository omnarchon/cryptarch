# Groups hardening: text for SPEC.md and CHANGELOG.md

Written by the groups fork. Nothing here has been applied to `docs/SPEC.md` or `CHANGELOG.md`.
Code: `groups/src/policy.rs` (new), `groups/src/group.rs`, `groups/src/delivery.rs`,
`groups/src/error.rs`, `groups/src/client.rs`, `groups/src/lib.rs`; tests: `groups/tests/hardening.rs`
(new, 17 tests), `groups/tests/common/mod.rs` (`foreign` helper), small edits to
`groups/tests/groups.rs` and `groups/tests/interop.rs` (key packages now go through the delivery service).
Attack harness before/after: `attack-harness/notes/groups-before.txt`, `groups-after.txt`.

## SPEC.md

### Replace §28.8 items 10 to 13 (added by the attack pass) with:

10. **Roles, consent and leaving: done (opt-in).** `Group::leave` sends a Remove proposal for the
    member's own leaf (anyone may leave, whatever the policy; another member commits it).
    `GroupPolicy::AdminsOnly` (§28.9) restricts who may add and remove members and protects the
    creator. The default stays `GroupPolicy::AnyMember`: any member may add and remove any other,
    including the creator, exactly as before, because changing it would break existing groups and
    apps. Apps that need a hierarchy should create groups with `Group::create_with`. The rules
    cannot change after creation (group-context changes are refused, §28.4); changing them means a
    new group. An admin is an *identity*, so all of an admin's devices have the rights.
11. **Limits: done, with generous defaults.** `GroupLimits` (§28.9) caps members, adds per commit,
    pending proposals and pending proposals per member, on the sender and on every receiver. The
    defaults only bound the damage (a full 1,024-add commit is about 0.4 s of work for each honest
    member, measured at about 0.4 ms per add); the real protection against sybil adds is the
    admins-only policy, or tighter limits in `GroupConfig`.
12. **Delivery service duties: done in the reference service.** `submit_commit` must vet the
    Welcome that comes with a commit (§28.5): see `welcome_is_for`. `MemoryDeliveryService` does.
    A real server must do the same. Any authenticated device can still drain a user's one-time key
    packages, and there is no last-resort key package yet (item 5): not addressed here.
13. **Forgetting a group: done.** `Group::forget` deletes a group's state from the client's key
    store; without it a removed member cannot be added to the same group again from the same
    client (`GroupAlreadyExists`).

### New §28.9 (after §28.8): Group rules, policy and limits

**Configuration.** `Group::create_with(client, &GroupConfig { policy, limits })`.
`Group::create` is `create_with(GroupConfig::default())`, and a group made with the default config
carries no extension and is byte for byte what it always was.

**Where the rules live.** A non-default config is written into the group context as a private-use
MLS extension of type `0xF0A1` (`RULES_EXTENSION_TYPE`, RFC 9420 §17.3) and listed in the group's
`RequiredCapabilities`, so (a) every member agrees on it (it is part of the confirmed group state,
RFC 9420 §8.1), (b) it reaches joiners through the Welcome, and (c) every key package must advertise
the extension type. Every key package made by `GroupClient` does; a plain OpenMLS client must list
`ExtensionType::Unknown(0xF0A1)` in its capabilities to be added to such a group.

**Encoding** (big-endian): `version u8 = 1 | mode u8 (0 any member, 1 admins only) | n u8 |
n * SHA-256(identity bytes) | max_members u32 | max_adds_per_commit u32 | max_pending_proposals u32 |
max_pending_per_member u32`. In admins-only mode the first hash is the creator and `n` is at most
`MAX_ADMINS + 1 = 33`; in any-member mode `n = 0`. Parsing is strict (unknown version or mode, wrong
length, a zero limit: `GroupError::InvalidConfig`, the join or create is refused).

**Policy `AdminsOnly { admins }`.** The creator and the listed identities are admins. A commit's
Add and Remove proposals are checked against *who proposed each one* (by value the committer, by
reference the original proposer), so an admin committing a non-admin's proposal does not launder it.
Rules: only admins add; only admins remove others; nobody but the creator removes the creator; a
member removing its own leaf (leaving) is always allowed; updates are only ever of one's own leaf
(§28.4). A violation is refused by every receiver as
`GroupError::CommitRefused { reason: NotAuthorized }` (commit) or `GroupError::NotAuthorized`
(standalone proposal, not stored), with the group unchanged.

**Limits.** Defaults (`GroupLimits::default`): 2,048 members; 1,024 adds per commit; 256 pending
proposals in total; 16 pending per member. Why: 1,024 adds lets the 999-member batched add of §28.6
through; 2,048 members is twice the size tested (Welcome about 25 MB); 256 stored proposals is a few
hundred KB (the unbounded store reached 46 MB for 600 proposals in the attack pass); 16 per member
stops one member filling the store and blocking everyone else's proposals. A commit that would exceed
`max_adds_per_commit` or leave more than `max_members` members (members now, plus adds, minus
distinct removals) is refused by every receiver (`CommitRefused { reason: LimitExceeded }`), and
`add` refuses before doing any key work. These defaults are part of the protocol: members of one
group must run versions that agree on them, or a commit one accepts and another refuses splits the
group (as with any refused commit, §28.4).

**One judge.** `Group::vet` checks credentials, authorization and limits and is called both on
received commits and on the commit this member has just staged, so a member never sends a commit
that honest members would refuse for these reasons.

### Add to §28.5 (Ordering and the delivery service): Welcome vetting

The server cannot read commits but can read, in the clear, which key packages a Welcome is for
(each `EncryptedGroupSecrets` names its key package by hash). A delivery service must accept a
Welcome only together with an accepted commit from an authenticated member, and only if every
secret names a key package the service itself published that no earlier Welcome has used, whose
owner is one of the identities the committer addressed, and every addressed identity owns one of
them (`delivery::welcome_is_for`). The check runs before anything changes, so a refused Welcome does
not even found a group. This stops a registered device from putting junk in any identity's inbox
(attack-pass finding E8a). Combined with `Group::join` no longer burning a key package on a refused
Welcome (above), a hostile inbox can no longer cost an invitation. Key packages that were not
published through the service (for example exchanged out of band) get no Welcome delivered by it.

## CHANGELOG.md (under Unreleased)

- **Groups: leave, admins-only policy, limits, vetted Welcomes, forget (from the groups attack
  pass).** New `Group::leave`, `Group::forget`, `Group::create_with(GroupConfig)`,
  `GroupConfig` / `GroupPolicy::{AnyMember, AdminsOnly}` / `GroupLimits`, `Group::limits`,
  `Group::is_admins_only`, `Group::may_change_members`, `RULES_EXTENSION_TYPE`,
  `delivery::welcome_is_for`, and errors `NotAuthorized`, `LimitExceeded`, `InvalidConfig`.
  A non-default config is a required group-context extension (`0xF0A1`), enforced by every receiver
  on every commit and proposal however it was built, so plain OpenMLS members cannot skip it. Default
  limits: 2,048 members, 1,024 adds per commit, 256 pending proposals (16 per member). The default
  policy and a default-config group are unchanged. `MemoryDeliveryService` now delivers a Welcome
  only for unused key packages it published, addressed to exactly their owners; key packages exchanged
  outside the service must be published through it first (**behaviour change for tests and apps that
  add key packages made out of band**). All key packages advertise the extension type. See SPEC §28.9.
  Not fixed: the impostor-add freeze (§28.4, §28.8 item 1) and one-time key package draining (item 12).

## What is NOT fixed, and why

- **Impostor-add freeze (E4b).** Needs the server-rollback design (§28.8 item 1). Still documented in §28.4.
- **Default groups stay any-member and generous.** Opt-in policy and tight limits are the protection;
  changing the defaults would break existing groups and the 1,000-member use case.
- **Key package draining / no last-resort key package (E7c).** A delivery-service rate limit and a
  last-resort package are a separate design (§28.8 items 5 and 12).
- **Policy cannot be changed after creation.** Group-context extension changes stay refused (§28.4).
- **A leaver remains a member until someone commits its removal.** MLS has no unilateral leave; the
  doc says so.
- **Sybil identities in a default group** are still possible up to the limits; only the admins-only
  policy (or tighter limits) stops them.

## Test results

`cd groups && cargo test`: 58 passed, 0 failed, 1 ignored (the 1,000-member test, which passes with
`cargo test --release --test large -- --ignored`: add 999 in 7.2 s, join 270 ms, remove 100 in 0.4 s).
`RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` clean. Mutation check: disabling each of
`Rules::authorize`, the receiver limits, the proposal-room check and the Welcome vetting makes
exactly the matching tests fail (4, 1, 2 and 2 tests), and restoring the code makes all 17 pass.

Attack harness (`groups-attack e4 e7 e8`), before: 3 held, 7 findings (E4a, E4b, E7a, E7b, E7c, E8a,
E8b). After: 5 held, 4 findings (E4a default group by design, E4b documented, E7a bounded by the
limits, E7c not addressed). New held: E4a.admins-only, E8b (rejoin after `forget`), and E7b and E8a
no longer reported.
