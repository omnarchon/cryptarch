// IndexedDB storage adapter for pqratchet in the browser.
// EXPERIMENTAL, UNAUDITED: do not use to protect real people yet.
//
// pqratchet never hands the app a private key: it exports encrypted blobs
// under a 32-byte storage key. This adapter keeps those blobs in IndexedDB
// and keeps the storage key itself encrypted under a NON-EXTRACTABLE
// WebCrypto AES-GCM key, which is also stored in IndexedDB (CryptoKey
// objects can be stored there without exposing their bytes to script).
// That protects against reading the database through the page's
// JavaScript APIs (another script on the origin cannot export the key's
// bytes). It does NOT protect against copying the browser profile, whose
// files likely hold the wrapping key too, and script running in the page
// can still *use* the key, so it is no defence against XSS.
//
// Save markers: `Session` and `PreKeyStore` blobs carry a save marker (a
// random id and a counter) that `load` checks against the marker you pass.
// `save` returns the new marker; record it. Anything stored here is
// restored together with the blobs when a whole profile is restored, so
// this adapter cannot keep the markers itself: keep them somewhere that is
// not rolled back with the profile (for example, your server).

const BLOBS = "blobs";
const KEYS = "keys";
const WRAPPING_KEY = "wrapping-key";
const STORAGE_KEY = "storage-key";

function request(req) {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export class PqIndexedDbStore {
  /** @param {IDBDatabase} db */
  constructor(db) {
    this.db = db;
  }

  /** Open (or create) the database `name`. */
  static async open(name = "pqratchet", indexedDB = globalThis.indexedDB) {
    const req = indexedDB.open(name, 1);
    req.onupgradeneeded = () => {
      req.result.createObjectStore(BLOBS);
      req.result.createObjectStore(KEYS);
    };
    return new PqIndexedDbStore(await request(req));
  }

  close() {
    this.db.close();
  }

  _store(name, mode) {
    return this.db.transaction(name, mode).objectStore(name);
  }

  /** Read a saved blob, or `undefined`. */
  async get(name) {
    const v = await request(this._store(BLOBS, "readonly").get(name));
    return v === undefined ? undefined : new Uint8Array(v);
  }

  /** Save a blob, overwriting any previous one. */
  async put(name, bytes) {
    await request(this._store(BLOBS, "readwrite").put(new Uint8Array(bytes), name));
  }

  /** Delete a blob. */
  async delete(name) {
    await request(this._store(BLOBS, "readwrite").delete(name));
  }

  /** Names of all saved blobs. */
  async names() {
    return (await request(this._store(BLOBS, "readonly").getAllKeys())).map(String);
  }

  async _readStorageKey() {
    const tx = this.db.transaction(KEYS, "readonly");
    const [wrapping, sealed] = await Promise.all([
      request(tx.objectStore(KEYS).get(WRAPPING_KEY)),
      request(tx.objectStore(KEYS).get(STORAGE_KEY)),
    ]);
    if (!wrapping || !sealed) return undefined;
    const raw = await globalThis.crypto.subtle.decrypt({ name: "AES-GCM", iv: sealed.iv }, wrapping, sealed.ct);
    return new Uint8Array(raw);
  }

  /**
   * The 32-byte pqratchet storage key, created on first use with
   * `generateStorageKey` (pass the function from the pqratchet module).
   * Kept encrypted at rest under a non-extractable AES-GCM key.
   *
   * Safe to call concurrently, from several tabs too: the check and the
   * write happen in one readwrite transaction (IndexedDB runs those one
   * at a time), so exactly one key is ever stored and every caller gets it.
   */
  async storageKey(generateStorageKey) {
    const existing = await this._readStorageKey();
    if (existing) return existing;

    // Prepare a candidate outside any transaction: WebCrypto is
    // asynchronous, and awaiting it would end an IndexedDB transaction.
    const subtle = globalThis.crypto.subtle;
    const wrapping = await subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const candidate = generateStorageKey();
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const ct = await subtle.encrypt({ name: "AES-GCM", iv }, wrapping, candidate);
    candidate.fill(0);

    // Store it only if no other caller has stored one meanwhile.
    await new Promise((resolve, reject) => {
      const tx = this.db.transaction(KEYS, "readwrite");
      const store = tx.objectStore(KEYS);
      store.get(WRAPPING_KEY).onsuccess = (e) => {
        if (e.target.result === undefined) {
          store.add(wrapping, WRAPPING_KEY);
          store.add({ iv, ct }, STORAGE_KEY);
        }
      };
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
    // Whichever caller won, this is now the one key.
    return this._readStorageKey();
  }

  /**
   * Save an Identity, PreKeyStore or Session under `name`. Returns the
   * object's save marker (a Uint8Array; `undefined` for an Identity):
   * record it where restores cannot roll it back, and pass it to `load`.
   */
  async save(name, object, storageKey) {
    if (typeof object.exportWithMarker === "function") {
      // Blob and marker from one lock, so the marker describes this blob.
      const { blob, saveMarker } = object.exportWithMarker(storageKey);
      await this.put(name, blob);
      return saveMarker;
    }
    await this.put(name, object.exportEncrypted(storageKey));
    return undefined;
  }

  /**
   * Load an object saved with `save`: pass its class (Identity,
   * PreKeyStore or Session). Returns `undefined` if nothing is saved.
   * For sessions and prekey stores, `lastSaveMarker` is required: the
   * marker the last `save` returned (see the note at the top), or `null`
   * if you have none. An older blob, or one of another session or store,
   * throws a PqError with kind "StaleState". Leaving it out throws a
   * PqError with kind "InvalidArgument" rather than skipping the check.
   */
  async load(name, cls, storageKey, lastSaveMarker) {
    const blob = await this.get(name);
    return blob === undefined ? undefined : cls.importEncrypted(storageKey, blob, lastSaveMarker);
  }
}
