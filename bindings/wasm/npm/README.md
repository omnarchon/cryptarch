# pqratchet (WebAssembly)

**Experimental. Not audited. Do not use to protect real people yet.**

Post-quantum end-to-end encryption for browsers: a hybrid PQXDH handshake
(X25519 + ML-KEM-1024), hybrid Ed25519 + ML-DSA-65 identities, the Double
Ratchet and an optional SPQR post-quantum ratchet, compiled from the Rust
crate [pqratchet](https://github.com/kya-chahiye/pqratchet).

```js
import init, { Identity, PreKeyStore, Session, generateStorageKey } from "pqratchet";
import { PqIndexedDbStore } from "pqratchet/indexeddb-store";

await init();
const alice = Identity.generate(), bob = Identity.generate();
const prekeys = new PreKeyStore(bob, 10);
const { bundles } = prekeys.upload(bob);           // give these to your server

const { session: a, message } = Session.initiate(alice, bundles[0], new TextEncoder().encode("hi"));
const { session: b, plaintext } = Session.accept(bob, prekeys, message);

const db = await PqIndexedDbStore.open();
const key = await db.storageKey(generateStorageKey); // kept wrapped by a non-extractable WebCrypto key
await db.save("session:alice", b, key);              // after every encrypt / decrypt
const newest = b.generation();                       // keep where a restore cannot roll it back
const again = await db.load("session:alice", Session, key, newest); // older blobs throw StaleState
```

Errors are thrown as `Error` with `name === "PqError"`, a numeric `code`
and a `kind` such as `"Decrypt"`. Full documentation:
`bindings/README.md` in the repository.

Licensed under Apache-2.0 OR MIT.
