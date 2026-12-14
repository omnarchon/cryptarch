// Tests the Node.js build of the Wasm bindings and the IndexedDB adapter.
// Run: bindings/wasm/build.sh && cd bindings/wasm/tests && npm ci && node --test
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import "fake-indexeddb/auto";
import { PqIndexedDbStore } from "../js/indexeddb-store.js";

const pq = createRequire(import.meta.url)("../pkg-node/pqratchet.js");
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
  const a2 = Session.importEncrypted(key, a.exportEncrypted(key));
  assert.equal(dec(b.decrypt(a2.encrypt(enc("restored")))), "restored");
  assert.throws(() => Session.importEncrypted(key.slice(1), new Uint8Array()), (e) => e.kind === "InvalidStorageKey");
});

test("post-quantum ratchet, signed handshake and pinning", () => {
  const { alice, bob, prekeys, upload } = setup();
  const opts = { postQuantumRatchet: true, signInitiator: true, pinnedPeer: bob.publicKey() };
  const s = Session.initiate(alice, upload.bundles[1], enc("pq"), opts);
  const r = Session.accept(bob, prekeys, s.message, { requireInitiatorSignature: true });
  assert.ok(r.session.hasPostQuantumRatchet() && r.session.initiatorSigned());
  for (let i = 0; i < 10; i++) {
    const [from, to] = i % 2 ? [s.session, r.session] : [r.session, s.session];
    assert.equal(dec(to.decrypt(from.encrypt(enc(`m${i}`)))), `m${i}`);
  }
  assert.throws(
    () => Session.initiate(alice, upload.lastResortBundle, enc("x"), { pinnedPeer: alice.publicKey() }),
    (e) => e.kind === "IdentityChanged",
  );
});

test("IndexedDB adapter keeps state across a restart", async () => {
  const { alice, bob, prekeys, upload } = setup();
  let db = await PqIndexedDbStore.open("test-db");
  const key = await db.storageKey(pq.generateStorageKey);
  assert.deepEqual(await db.storageKey(pq.generateStorageKey), key, "same key on second call");

  const s = Session.initiate(alice, upload.bundles[0], enc("hello"));
  const r = Session.accept(bob, prekeys, s.message);
  await db.save("identity", bob, key);
  await db.save("prekeys", prekeys, key);
  await db.save("session:alice", r.session, key);
  assert.deepEqual((await db.names()).sort(), ["identity", "prekeys", "session:alice"]);
  db.close();

  // "Restart": reopen, recover the storage key, load everything.
  db = await PqIndexedDbStore.open("test-db");
  const key2 = await db.storageKey(pq.generateStorageKey);
  assert.deepEqual(key2, key);
  const bob2 = await db.load("identity", Identity, key2);
  assert.deepEqual(bob2.publicKey(), bob.publicKey());
  assert.equal((await db.load("prekeys", PreKeyStore, key2)).oneTimePrekeysRemaining(), 2);
  const session = await db.load("session:alice", Session, key2);
  assert.equal(dec(session.decrypt(s.session.encrypt(enc("after restart")))), "after restart");
  assert.equal(await db.load("missing", Session, key2), undefined);
  await db.delete("session:alice");
  assert.equal(await db.get("session:alice"), undefined);
  db.close();
});
