/** Anything pqratchet can save: Identity, PreKeyStore or Session. */
export interface Exportable { exportEncrypted(storageKey: Uint8Array): Uint8Array; }
export interface Importable<T> { importEncrypted(storageKey: Uint8Array, blob: Uint8Array, minGeneration: number): T; }

/** IndexedDB storage for pqratchet blobs; see indexeddb-store.js. */
export declare class PqIndexedDbStore {
  constructor(db: IDBDatabase);
  static open(name?: string, indexedDB?: IDBFactory): Promise<PqIndexedDbStore>;
  close(): void;
  get(name: string): Promise<Uint8Array | undefined>;
  put(name: string, bytes: Uint8Array): Promise<void>;
  delete(name: string): Promise<void>;
  names(): Promise<string[]>;
  storageKey(generateStorageKey: () => Uint8Array): Promise<Uint8Array>;
  save(name: string, object: Exportable, storageKey: Uint8Array): Promise<void>;
  load<T>(name: string, cls: Importable<T>, storageKey: Uint8Array, minGeneration?: number): Promise<T | undefined>;
}
