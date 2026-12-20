# Notes for SPEC §27 and CHANGELOG: key-transparency hardening

Written by the KT fork. The code is in `kt/src` and `kt/tests` (`message_size.rs`, `backdating.rs`).
Nothing here edits `docs/SPEC.md` or `CHANGELOG.md`; the parent should apply it.

## Replace the paragraph the parent already added at the end of "Why this catches a lying server" (§27.7)

The paragraph beginning "*Timing of detection.*" says decoders do not cap total size and that the
application must bound the response size. Both statements are now out of date. Replace the whole
paragraph with the two below.

> *Timing of detection and the backdating check.* Timestamps are chosen by the log. Checked only for
> monotonicity and against `max_age_ms`, they let a log stamp its newest entries up to `max_age_ms`
> in the past, which delayed the owner's detection of a hidden version by up to about
> `rmw_ms + max_age_ms` (measured with `attack-harness/kt-attack`: 16 h with honest timestamps, 39 h
> with entries trailing real time by 23 h, at the defaults and hourly entries).
>
> The client now keeps the local time at which it last accepted an answer
> (`Verifier::observed_ms`, set by `search`, `Monitor::verify` and `ContactMonitor::verify`, also
> when the tree did not grow). When a later answer shows a larger tree, its newest entry must be
> stamped no earlier than that time less `LogConfig::max_head_lag_ms` (default one hour), or the
> answer is refused with `BadTimestamp` and nothing changes. The argument: at local time `t` the
> log had exactly the entries in the head the client accepted (a replica may lag, and clocks may
> differ, by at most the slack); every entry added afterwards was therefore created, and honestly
> stamped, no earlier than `t` less the slack. The rule needs no trusted time source and no change to
> the wire format or the known-answer vectors. It is relative to the client's own clock, so a client
> that has accepted no answer yet (a new `Verifier`, or one restored with `resume`) is not
> protected until its first accepted answer; restore it with `Verifier::resume_observed` together
> with `Verifier::observed_ms` to keep the protection across a restart. `update_head` (gossip)
> carries no clock and clears the observation until the next answer.
>
> Effect, same experiment with the owner monitoring hourly: a log trailing real time by 23 h is now
> refused (`BadTimestamp`, +2 h); the strongest backdating that still passes trails by exactly the
> slack, which delays detection from 39 h to 17 h against 16 h for an honest log. What remains is
> inherent: a log that stamps each entry up to `max_head_lag_ms` behind the clients' last look, and
> stalls until `max_age_ms` forces a new entry, can still delay detection to about
> `max(rmw_ms, max_age_ms)` plus that slack. A tighter bound needs a time source the log does not
> control (for example an auditor's `checked_through_ms` as a floor, §27.13). Operators who want a
> shorter window lower `max_age_ms` and `rmw_ms` together (the log must then add an entry at least
> that often, and owners must monitor that often) and keep `max_head_lag_ms` at the real replica
> lag, with a margin: a client served a head older than the slack and then the primary's newer
> entries is refused until it asks again, which is a false alarm of kind `Clock`.
>
> *Message size caps (§27.6).* Every decoder of an untrusted network message refuses input over a
> cap, before parsing or allocating (`Error::Decode`): `MAX_HEAD_LEN` (1 MiB) for tree heads, key
> transitions and gossiped heads; `MAX_REQUEST_LEN` (2 MiB) for monitor and contact requests, the
> most the list limits allow (about 1.3 MB); `MAX_AUDIT_LEN` (8 MiB) for audit answers, the most
> `MAX_ENTRIES` entries and `MAX_LOG_KEYS` transitions allow (5.1 MiB); and
> `MAX_MESSAGE_LEN` (64 MiB) for search, monitor and contact answers. Typical answers are about 10
> to 15 KB (§27.9). The worst honest case is a monitor answer carrying many entries: with every entry
> distinguished (`rmw_ms = 0`) and a label of 300 versions, one answer with all 1,730 entries of a
> test log was 12.6 MiB (about 7.5 KB per entry, the 300 version updates included), so an answer
> with `MAX_PROOF_ITEMS` (4,096) entries is about 30 MB and the cap leaves about a twofold margin
> there. (A first cap of 16 MiB was refused by exactly this measurement: it would have rejected an
> honest answer.) The count limits alone (`MAX_PROOF_ITEMS`, `MAX_LIST`) would allow answers of
> gigabytes (a monitor answer with `MAX_LIST` updates is 133 MB, computed), so `MAX_MESSAGE_LEN` is
> the binding limit for those three types and a log must split a larger answer (a monitor already
> accepts partial answers). A 541 MB answer used to be accepted in 137 ms and about 500 MB; it is
> now refused before any parsing (about 40 ns). Saved-state decoders
> (`Monitor`, `ContactMonitor`, `Auditor`) are not network messages and are not capped.
> Applications should still bound how much they read from the network.

## §27.6 wire-limits table (add a row, or a sentence)

> Size limits: head, transition and gossip 1 MiB; requests 2 MiB; audit answer 8 MiB; search,
> monitor and contact answers 64 MiB. A message over its limit is `Decode`.

## CHANGELOG, under Unreleased

> - **Key transparency: total-size caps on every network decoder.** `TreeHead`, `KeyTransition`,
>   `GossipHead` and `AuditorTreeHead` (`MAX_HEAD_LEN`, 1 MiB), `MonitorRequest` and
>   `ContactRequest` (`MAX_REQUEST_LEN`, 2 MiB), `AuditResponse` (`MAX_AUDIT_LEN`, 8 MiB) and
>   `SearchResponse`, `MonitorResponse` and `ContactResponse` (`MAX_MESSAGE_LEN`, 64 MiB) refuse
>   longer input with `Error::Decode` before parsing. Found by the attack pass: a 541 MB answer was
>   accepted (137 ms, about 500 MB). The caps are new public constants; honest answers are 50 to
>   1,000 times smaller. New tests `kt/tests/message_size.rs`.
> - **Key transparency: backdating check.** New `LogConfig::max_head_lag_ms` (default one hour,
>   `DEFAULT_MAX_HEAD_LAG_MS`): an answer that shows a larger tree is refused with
>   `BadTimestamp` if its newest entry is stamped earlier than the client's last accepted answer
>   less this slack. A log can no longer hold its stamps up to `max_age_ms` in the past to delay the
>   owner's detection (39 h measured, now refused; the strongest remaining attack: 17 h against 16 h
>   honest). New `Verifier::observed_ms` and `Verifier::resume_observed` to persist the
>   observation across restarts; `Verifier::resume` still works and starts without one. **API:**
>   `LogConfig` has a new public field (no struct-literal use in the workspace); set
>   `max_head_lag_ms = u64::MAX` for the old behaviour. `BadTimestamp` can now also mean a replica
>   lagging by more than the slack: raise the slack to the real lag. New tests
>   `kt/tests/backdating.rs`.

## What is NOT fixable, and why

* **Backdating cannot be removed entirely without a time source the log does not control.** Entry
  timestamps are the log's own claim. The strongest client-side rule that stays sound for an honest
  log with replicas is "no entry added after my last look is stamped earlier than my look, less the
  replica lag". A log that obeys it can still keep its stamps `max_head_lag_ms` behind and stall new
  entries until `max_age_ms` forces one, so detection is bounded by about `max(rmw_ms, max_age_ms)`
  plus the slack, not by `rmw_ms`. To go lower: smaller `max_age_ms` and `rmw_ms` (the log must then
  append, and owners must monitor, at least that often), or an independent time anchor
  (auditors' signed `checked_through_ms`, §27.13, as a floor).
* **The slack is a deployment assumption.** It is sound only if replica lag plus clock skew stay
  under `max_head_lag_ms`. If a deployment cannot promise that, the check turns replica lag into
  `BadTimestamp` false alarms; raise the slack (the protection shrinks accordingly) or set it to
  `u64::MAX` to switch the check off.
* **A client that never looks is not helped.** The floor is the client's last accepted answer, so
  an owner who checks rarely gets a floor that is old; the protection scales with how often the
  owner monitors, as the monitoring guarantee already does.
* **The proof-bearing answer cap is a limit, not a count.** An answer over 64 MiB is refused even if
  its counts are within `MAX_PROOF_ITEMS` and `MAX_LIST`; a log that wants to serve one must
  split it. `MAX_LIST` updates in a monitor answer (133 MB) no longer fit, and neither would 4,096 entries of unusually deep ladders (more than about 16 KB each).

## Files changed (all in `kt/` unless noted)

* `src/codec.rs`: `Reader::bounded`.
* `src/types.rs`: `MAX_HEAD_LEN`, `MAX_REQUEST_LEN`, `MAX_AUDIT_LEN`, `MAX_MESSAGE_LEN`; capped decoders for `TreeHead`, `SearchResponse`, `MonitorRequest`, `MonitorResponse`, `ContactRequest`, `ContactResponse`, `AuditResponse`.
* `src/log_key.rs`, `src/auditor.rs`: capped `KeyTransition`, `GossipHead`, `AuditorTreeHead`.
* `src/verifier.rs`: `LogConfig::max_head_lag_ms`, `DEFAULT_MAX_HEAD_LAG_MS`, `Verifier::{observed_ms, resume_observed}`, `check_not_backdated`, `accept_head`.
* `src/monitor.rs`, `src/contact.rs`: apply the rule and record the observation.
* `src/error.rs`, `src/lib.rs`: docs and re-exports.
* `tests/message_size.rs` (4 fast tests, 2 `#[ignore]`d scale tests, ~30 s in release),
  `tests/backdating.rs` (6 tests).
* `attack-harness/kt-attack` (outside `kt/`, minimal): the `timestamps` experiment gained policy 4
  (the strongest backdating the check allows) and the `KT_ATTACK_HEAD_LAG_MS` environment knob
  (`18446744073709551615` = check off = the old behaviour) so before and after can be compared.

## Before and after (`kt-attack timestamps`, owner monitoring hourly, log omits the new-version report)

| | check OFF (old) | default 1 h slack |
|---|---|---|
| honest log | detected after 16 h | 16 h |
| entries trail real time by 23 h | 39 h | refused: `BadTimestamp` at +2 h |
| stall, then trail by 23 h | owner gets `BadRange` at +24 h | refused: `BadTimestamp` at +2 h |
| strongest attack the check allows (trail by exactly the slack) | not applicable | 17 h |

The amplification case (`kt-attack` bin `amp`): the 541,570,410-byte answer was parsed in 137 ms into
about 500 MB; it is now refused immediately, as is a 145 MB answer; a 39.5 MB answer (inside the cap)
still decodes in 8 ms and is rejected by verification.
