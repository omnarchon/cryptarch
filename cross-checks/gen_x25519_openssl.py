"""Writes vectors/x25519_openssl.json: X25519 results computed by OpenSSL
(through pyca/cryptography), for random keys and hostile u-coordinates
(bit 255 set, non-canonical values >= p, low-order points).

    python3 gen_x25519_openssl.py
"""
import json, os
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization as s

P = 2**255 - 19
raw = (s.Encoding.Raw, s.PublicFormat.Raw)

def le(n): return n.to_bytes(32, "little")

special = [0, 1, P - 1, P, P + 1, 2**255 - 1, 2**256 - 1, 9,
           # low-order points (Bernstein's list)
           0xe0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800,
           0x5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157]
cases = []
for i in range(3000):
    sk = os.urandom(32)
    if i < len(special) * 20:
        u = le(special[i % len(special)] % 2**256)
    elif i % 4 == 0:
        u = bytearray(X25519PrivateKey.generate().public_key().public_bytes(*raw)); u[31] |= 0x80; u = bytes(u)
    elif i % 4 == 1:
        u = os.urandom(32)  # may be >= p, top bit random
    else:
        u = X25519PrivateKey.generate().public_key().public_bytes(*raw)
    k = X25519PrivateKey.from_private_bytes(sk)
    try:
        out = k.exchange(X25519PublicKey.from_public_bytes(u)).hex()
    except ValueError:
        out = None  # OpenSSL refuses an all-zero result
    cases.append({"sk": sk.hex(), "pk": k.public_key().public_bytes(*raw).hex(), "u": u.hex(), "shared": out})
json.dump({"source": "OpenSSL via pyca/cryptography", "cases": cases}, open("vectors/x25519_openssl.json", "w"), indent=0)
print(len(cases), sum(c["shared"] is None for c in cases), "refused")
