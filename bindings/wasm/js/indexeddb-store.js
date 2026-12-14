// IndexedDB storage adapter for pqratchet in the browser.
// EXPERIMENTAL, UNAUDITED: do not use to protect real people yet.
//
// pqratchet never hands the app a private key: it exports encrypted blobs
// under a 32-byte storage key. This adapter keeps those blobs in IndexedDB
// and keeps the storage key itself encrypted under a NON-EXTRACTABLE
// WebCrypto AES-GCM key, which is also stored in IndexedDB (CryptoKey
// objects can be stored there without ever exposing their bytes). Script
// running in the page can still *use* the key while it runs, so this
// protects against copying the database, not against XSS.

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

  /**
   * The 32-byte pqratchet storage key, created on first use with
   * `generateStorageKey` (pass the function from the pqratchet module).
   * Kept encrypted at rest under a non-extractable AES-GCM key.
   */
  async storageKey(generateStorageKey) {
    const subtle = globalThis.crypto.subtle;
    let wrapping = await request(this._store(KEYS, "readonly").get(WRAPPING_KEY));
    const sealed = await request(this._store(KEYS, "readonly").get(STORAGE_KEY));
    if (wrapping && sealed) {
      const raw = await subtle.decrypt({ name: "AES-GCM", iv: sealed.iv }, wrapping, sealed.ct);
      return new Uint8Array(raw);
    }
    wrapping = await subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const key = generateStorageKey();
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
    const ct = await subtle.encrypt({ name: "AES-GCM", iv }, wrapping, key);
    const tx = this.db.transaction(KEYS, "readwrite");
    tx.objectStore(KEYS).put(wrapping, WRAPPING_KEY);
    tx.objectStore(KEYS).put({ iv, ct }, STORAGE_KEY);
    await new Promise((resolve, reject) => {
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
    });
    return key;
  }

  /** Save an Identity, PreKeyStore or Session under `name`. */
  async save(name, object, storageKey) {
    await this.put(name, object.exportEncrypted(storageKey));
  }

  /**
   * Load an object saved with `save`: pass its class (Identity,
   * PreKeyStore or Session). Returns `undefined` if nothing is saved.
   */
  async load(name, cls, storageKey) {
    const blob = await this.get(name);
    return blob === undefined ? undefined : cls.importEncrypted(storageKey, blob);
  }
}
