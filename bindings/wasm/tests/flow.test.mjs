// Tests the Node.js build of the Wasm bindings and the IndexedDB adapter.
// Run: bindings/wasm/build.sh && cd bindings/wasm/tests && npm ci && node --test
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import "fake-indexeddb/auto";
import { readFileSync } from "node:fs";
import { PqIndexedDbStore } from "../js/indexeddb-store.js";
import * as web from "../pkg/cryptarch.js";

const pq = createRequire(import.meta.url)("../pkg-node/cryptarch.js");
const { Identity, PreKeyStore, Session, MessageKind } = pq;
const enc = (s) => new TextEncoder().encode(s);
const dec = (b) => new TextDecoder().decode(b);

function setup() {
  const alice = Identity.generate();
  const bob = Identity.generate();
  const prekeys = new PreKeyStore(bob, 3);
  const upload = prekeys.upload(bob);
  return { alice, bob, prekeys, upload };
}

test("conversation, errors and storage", () => {
  assert.equal(pq.apiVersion(), 1);
  const { alice, bob, prekeys, upload } = setup();
  assert.ok(alice.isHybrid());
  assert.equal(upload.bundles.length, 3);
  assert.deepEqual(upload.identity, bob.publicKey());
  assert.equal(pq.messageKind(upload.bundles[0]), MessageKind.PreKeyBundle);

  const { session: a, message } = Session.initiate(alice, upload.bundles[0], enc("hi Bob"));
  assert.equal(pq.messageKind(message), MessageKind.PreKeyMessage);
  const id = pq.handshakeId(message);
  assert.equal(id.length, 32);
  assert.deepEqual(pq.handshakeId(message), id);
  assert.throws(() => pq.handshakeId(upload.bundles[0]));
  const { session: b, plaintext } = Session.accept(bob, prekeys, message);
  assert.equal(dec(plaintext), "hi Bob");
  assert.equal(prekeys.oneTimePrekeysRemaining(), 2);
  assert.equal(a.safetyNumber(), b.safetyNumber());
  assert.equal(a.safetyNumber(), pq.safetyNumber(alice.publicKey(), bob.publicKey()));

  const reply = b.encrypt(enc("hi Alice"));
  assert.equal(dec(a.decrypt(reply)), "hi Alice");
  assert.throws(() => a.decrypt(reply), (e) => e.name === "PqError" && e.code === 10 && e.kind === "DuplicateMessage");
  const forged = a.encrypt(enc("x"));
  forged[forged.length - 1] ^= 1;
  assert.throws(() => b.decrypt(forged), (e) => e.code === 6 && e.kind === "Decrypt");
  assert.throws(() => Session.accept(bob, prekeys, message), (e) => e.kind === "UnknownPreKey");

  const key = pq.generateStorageKey();
  assert.equal(key.length, 32);
  const saved = a.exportWithMarker(key);
  assert.deepEqual(saved.saveMarker, a.saveMarker());
  const a2 = Session.importEncrypted(key, saved.blob, saved.saveMarker);
  assert.equal(a.saveMarker().length, 24);
  assert.equal(dec(b.decrypt(a2.encrypt(enc("restored")))), "restored");
  assert.throws(() => Session.importEncrypted(key.slice(1), new Uint8Array(), null), (e) => e.kind === "InvalidStorageKey");
  // Re-review N3: a missing or wrongly typed marker is refused, not skipped.
  for (const bad of [undefined, 0, [1, 2], a.saveMarker().slice(1)]) {
    assert.throws(() => Session.importEncrypted(key, a.exportEncrypted(key), bad), (e) => e.kind === "InvalidArgument", String(bad));
  }
  assert.ok(Session.importEncrypted(key, a.exportEncrypted(key), null));
});

// Review H1: an older blob would lose messages; it is refused.
test("restoring an older session blob is refused", () => {
  const { alice, bob, prekeys, upload } = setup();
  const s = Session.initiate(alice, upload.bundles[0], enc("hi"));
  const r = Session.accept(bob, prekeys, s.message);
  s.session.decrypt(r.session.encrypt(enc("reply")));
  const key = pq.generateStorageKey();
  const old = s.session.exportEncrypted(key);
  s.session.encrypt(enc("secret one"));
  const newest = s.session.saveMarker();
  assert.throws(() => Session.importEncrypted(key, old, newest), (e) => e.kind === "StaleState" && e.code === 21);
  assert.ok(Session.importEncrypted(key, s.session.exportEncrypted(key), newest));

  // Re-review N1: a backup of an earlier session with the same contact is
  // refused once the app records the new session's marker.
  const again = Session.initiate(alice, upload.bundles[1], enc("hi again"));
  assert.throws(() => Session.importEncrypted(key, old, again.session.saveMarker()), (e) => e.kind === "StaleState");
});

// Review M1: options fail closed.
test("session options are checked strictly", () => {
  const { alice, bob, prekeys, upload } = setup();
  const s = Session.initiate(alice, upload.bundles[0], enc("hi"));
  for (const bad of [{ requireInitiatorSignature: "true" }, { requireInitiatorSignature: 1 }, { requireInitiatorSignatures: true }, "strict"]) {
    assert.throws(() => Session.accept(bob, prekeys, s.message, bad), (e) => e.kind === "InvalidArgument", JSON.stringify(bad));
  }
  assert.throws(() => Session.accept(bob, prekeys, s.message, { requireInitiatorSignature: true }), (e) => e.kind === "InvalidSignature");
  assert.throws(() => Session.initiate(alice, upload.bundles[1], enc("x"), { pinnedPeer: [1, 2] }), (e) => e.kind === "InvalidArgument");
});

// Review L1: no plaintext left in Wasm linear memory after decrypt.
test("decrypted plaintext is not left in Wasm memory", () => {
  const exports = web.initSync({ module: readFileSync(new URL("../pkg/cryptarch_bg.wasm", import.meta.url)) });
  const alice = web.Identity.generate(), bob = web.Identity.generate();
  const prekeys = new web.PreKeyStore(bob, 1);
  const upload = prekeys.upload(bob);
  const s = web.Session.initiate(alice, upload.bundles[0], enc("hello"));
  const r = web.Session.accept(bob, prekeys, s.message);
  const marker = enc("PLAINTEXT-MARKER-0123456789");
  const wire = r.session.encrypt(marker);
  marker.fill(0);
  const out = s.session.decrypt(wire);
  assert.equal(dec(out), "PLAINTEXT-MARKER-0123456789");
  const mem = Buffer.from(exports.memory.buffer);
  assert.equal(mem.indexOf(Buffer.from("PLAINTEXT-MARKER-0123456789")), -1, "plaintext found in linear memory");
});

test("post-quantum ratchet, signed handshake and pinning", () => {
  const { alice, bob, prekeys, upload } = setup();
  const opts = { postQuantumRatchet: true, signInitiator: true, pinnedPeer: bob.publicKey(), requirePadding: true };
  const s = Session.initiate(alice, upload.bundles[1], enc("pq"), opts);
  const r = Session.accept(bob, prekeys, s.message, { requireInitiatorSignature: true });
  assert.ok(r.session.hasPostQuantumRatchet() && r.session.initiatorSigned());
  for (let i = 0; i < 10; i++) {
    const [from, to] = i % 2 ? [s.session, r.session] : [r.session, s.session];
    assert.equal(dec(to.decrypt(from.encrypt(enc(`m${i}`)))), `m${i}`);
  }
  // Cover messages (Phase 6).
  assert.ok(s.session.isPadded());
  assert.equal(r.session.decrypt(s.session.encryptCover(10)), undefined);
  assert.equal(dec(r.session.decrypt(s.session.encrypt(enc("real")))), "real");
  // Re-review N5: a cover prekey message that arrives first starts a
  // session with no plaintext.
  const c = Session.initiate(alice, upload.bundles[2], enc("lost"));
  const first = Session.accept(bob, prekeys, c.session.encryptCover(4));
  assert.equal(first.plaintext, undefined);
  assert.equal(dec(first.session.decrypt(c.session.encrypt(enc("real")))), "real");
  assert.throws(
    () => Session.initiate(alice, upload.lastResortBundle, enc("x"), { pinnedPeer: alice.publicKey() }),
    (e) => e.kind === "IdentityChanged",
  );
});

test("IndexedDB adapter keeps state across a restart", async () => {
  const { alice, bob, prekeys, upload } = setup();
  let db = await PqIndexedDbStore.open("test-db");
  // Review M2: concurrent first use agrees on one key.
  const race = await PqIndexedDbStore.open("race-db");
  const keys = await Promise.all([race.storageKey(pq.generateStorageKey), race.storageKey(pq.generateStorageKey), race.storageKey(pq.generateStorageKey)]);
  assert.deepEqual(keys[0], keys[1]);
  assert.deepEqual(keys[0], keys[2]);
  race.close();
  const race2 = await PqIndexedDbStore.open("race-db");
  assert.deepEqual(await race2.storageKey(pq.generateStorageKey), keys[0]);
  race2.close();

  const key = await db.storageKey(pq.generateStorageKey);
  assert.deepEqual(await db.storageKey(pq.generateStorageKey), key, "same key on second call");

  const s = Session.initiate(alice, upload.bundles[0], enc("hello"));
  const r = Session.accept(bob, prekeys, s.message);
  assert.equal(await db.save("identity", bob, key), undefined);
  const prekeysMarker = await db.save("prekeys", prekeys, key);
  const oldSession = r.session.exportEncrypted(key);
  r.session.encrypt(enc("one more"));
  const sessionMarker = await db.save("session:alice", r.session, key);
  assert.deepEqual(sessionMarker, r.session.saveMarker());
  assert.deepEqual((await db.names()).sort(), ["identity", "prekeys", "session:alice"]);
  db.close();

  // "Restart": reopen, recover the storage key, load everything.
  db = await PqIndexedDbStore.open("test-db");
  const key2 = await db.storageKey(pq.generateStorageKey);
  assert.deepEqual(key2, key);
  const bob2 = await db.load("identity", Identity, key2);
  assert.deepEqual(bob2.publicKey(), bob.publicKey());
  assert.equal((await db.load("prekeys", PreKeyStore, key2, prekeysMarker)).oneTimePrekeysRemaining(), 2);
  // Re-review N3: load without a marker is refused, and a rolled-back blob
  // is caught.
  await assert.rejects(db.load("session:alice", Session, key2), (e) => e.kind === "InvalidArgument");
  await db.put("session:old", oldSession);
  await assert.rejects(db.load("session:old", Session, key2, sessionMarker), (e) => e.kind === "StaleState");
  const session = await db.load("session:alice", Session, key2, sessionMarker);
  assert.equal(dec(session.decrypt(s.session.encrypt(enc("after restart")))), "after restart");
  assert.equal(await db.load("missing", Session, key2, null), undefined);
  await db.delete("session:alice");
  assert.equal(await db.get("session:alice"), undefined);
  db.close();
});
