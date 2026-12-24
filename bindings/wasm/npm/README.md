# cryptarch (WebAssembly)

**Experimental. Not audited. Do not use to protect real people yet.**

Post-quantum end-to-end encryption for browsers: a hybrid PQXDH handshake
(X25519 + ML-KEM-1024), hybrid Ed25519 + ML-DSA-65 identities, the Double
Ratchet and an optional SPQR post-quantum ratchet, compiled from the Rust
crate [cryptarch](https://github.com/omnarchon/cryptarch).

```js
import init, { Identity, PreKeyStore, Session, generateStorageKey } from "@omnarchon/cryptarch";
import { PqIndexedDbStore } from "@omnarchon/cryptarch/indexeddb-store";

await init();
const alice = Identity.generate(), bob = Identity.generate();
const prekeys = new PreKeyStore(bob, 10);
const { bundles } = prekeys.upload(bob);           // give these to your server

const { session: a, message } = Session.initiate(alice, bundles[0], new TextEncoder().encode("hi"));
const { session: b, plaintext } = Session.accept(bob, prekeys, message);

const db = await PqIndexedDbStore.open();
const key = await db.storageKey(generateStorageKey); // kept wrapped by a non-extractable WebCrypto key
const marker = await db.save("session:alice", b, key); // after every encrypt / decrypt;
                                                     // keep the marker where a restore cannot roll it back
const again = await db.load("session:alice", Session, key, marker); // older blobs throw StaleState

const text = again.decrypt(a.encrypt(new TextEncoder().encode("hello")));
if (text !== undefined) show(text);                  // undefined: a cover message, show nothing
```

Errors are thrown as `Error` with `name === "PqError"`, a numeric `code`
and a `kind` such as `"Decrypt"`. Full documentation:
`bindings/README.md` in the repository.

Licensed under Apache-2.0 OR MIT.
