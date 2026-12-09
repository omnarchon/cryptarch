"""Independent computation of the M4 post-quantum KDFs (docs/SPEC.md §19)
with Python's hmac/hashlib only. Writes src/pq_ratchet/kdf_vectors/*.txt.

Run from the crate root:  python3 tests/vectors/gen_pq_kdf.py
"""
import hashlib, hmac, os, struct

def hkdf(salt, ikm, info, n):
    salt = salt if salt is not None else b"\0" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]

SPQR = b"pqratchet_SPQR_v1_ML-KEM-768_SHA-256"
BRAID = b"pqratchet_MLKEM768_SHA-256"
TR = b"pqratchet_TripleRatchet_v1"
SPLIT = b"pqratchet_TripleRatchet_v1_SplitSecret"
s = lambda b: bytes([b]) * 32

vectors = {
    "split": hkdf(None, s(1), SPLIT, 64),
    "scka_init": hkdf(None, s(2), SPQR + b":Chain Start", 96),
    "scka_rk": hkdf(s(3), s(4), SPQR + b":Chain Add Epoch" + struct.pack(">Q", 7), 96),
    "scka_ck": hkdf(None, s(5), SPQR + b":Chain Next" + struct.pack(">I", 9), 64),
    "braid_key": hkdf(None, s(6), BRAID + b":SCKA Key" + struct.pack(">Q", 3), 32),
    "hybrid": hkdf(s(8), s(7), TR, 44),
}
d = os.path.join("src", "pq_ratchet", "kdf_vectors")
os.makedirs(d, exist_ok=True)
for name, v in vectors.items():
    with open(os.path.join(d, name + ".txt"), "w") as f:
        f.write(v.hex() + "\n")
    print(name, v.hex())
