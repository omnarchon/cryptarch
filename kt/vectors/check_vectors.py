#!/usr/bin/env python3
"""Recompute pqratchet-kt's known-answer vectors (SPEC §27.11) from the
SPEC text alone, with Python's hashlib. Must print the same values as the
`vectors::known_answers` unit test in kt/src/types.rs."""
import hashlib


def H(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


# Search key and commitment (SPEC §27.2).
print(H(b"pqratchet_kt_v1_SearchKey", bytes([5]), b"alice").hex())
ik = bytes([1]) + bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
print(H(b"pqratchet_kt_v1_Commitment", bytes([7]) * 32, bytes([5]), b"alice",
        (3).to_bytes(4, "big"), len(ik).to_bytes(4, "big"), ik).hex())

# empty[256] (SPEC §27.2).
E = [H(b"\x12")]
for _ in range(256):
    E.append(H(b"\x11", E[-1], E[-1]))
print(E[256].hex())

# A 3-leaf log tree, RFC 9162 (SPEC §27.3).
def leaf(t, r):
    return H(b"\x00", t.to_bytes(8, "big"), r)

l = [leaf(i, bytes([i]) * 32) for i in (1, 2, 3)]
print(H(b"\x01", H(b"\x01", l[0], l[1]), l[2]).hex())

# A prefix tree with keys 00..00 and 80..80 (SPEC §27.4).
def bit(k, d):
    return (k[d // 8] >> (7 - d % 8)) & 1

def single(k, c, depth):
    n = H(b"\x10", k, c)
    for d in range(255, depth - 1, -1):
        sib = E[255 - d]
        n = H(b"\x11", sib, n) if bit(k, d) else H(b"\x11", n, sib)
    return n

print(H(b"\x11", single(bytes(32), bytes([1]) * 32, 1), single(bytes([0x80]) * 32, bytes([2]) * 32, 1)).hex())

# TreeHeadTBS (SPEC §27.5).
print((b"pqratchet_kt_v1_TreeHead" + (0xF001).to_bytes(2, "big") + (3).to_bytes(8, "big") + bytes([9]) * 32).hex())
