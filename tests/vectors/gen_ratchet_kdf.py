"""Independent computation of the Double Ratchet KDF vectors (docs/SPEC.md §9)
with Python's hmac/hashlib only. Writes src/ratchet/kdf_vectors/*.txt.

Run from the crate root:  python3 tests/vectors/gen_ratchet_kdf.py
Pass --check to compare with the files instead of writing them.
"""
import hashlib, hmac, pathlib, sys

def hkdf(salt, ikm, info, n):
    salt = salt if salt is not None else b"\0" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]

s = lambda b: bytes([b]) * 32
ROOT = b"cryptarch_DoubleRatchet_RootKey"
MSG = b"cryptarch_DoubleRatchet_MessageKey"

rk_ck = hkdf(s(1), s(2), ROOT, 64)
mk = hmac.new(s(3), b"\x01", hashlib.sha256).digest()
ck2 = hmac.new(s(3), b"\x02", hashlib.sha256).digest()
aead = hkdf(None, s(4), MSG, 44)

vectors = {
    "rk": rk_ck[:32], "ck": rk_ck[32:], "ck2": ck2, "mk": mk,
    "aead_key": aead[:32], "nonce": aead[32:],
}
out = pathlib.Path("src/ratchet/kdf_vectors")
ok = True
for name, v in vectors.items():
    path = out / f"{name}.txt"
    if "--check" in sys.argv:
        same = path.read_text().strip() == v.hex()
        ok &= same
        print(name, "ok" if same else "DIFFERS")
    else:
        path.write_text(v.hex() + "\n")
        print(name, v.hex())
sys.exit(0 if ok else 1)
