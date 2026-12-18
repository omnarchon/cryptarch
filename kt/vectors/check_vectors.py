#!/usr/bin/env python3
"""Recompute pqratchet-kt's known-answer vectors (SPEC §27.11) from the
SPEC text alone, with Python's hashlib, and compare them with the values
frozen in the `vectors::known_answers` unit test in kt/src/types.rs.
Exits non-zero on any mismatch."""
import hashlib
import pathlib
import re
import sys


def H(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def bit(k, d):
    return (k[d // 8] >> (7 - d % 8)) & 1


def compute():
    out = []
    # Search key and commitment (SPEC §27.2).
    out.append(H(b"pqratchet_kt_v3_SearchKey", bytes([5]), b"alice", (2).to_bytes(4, "big")).hex())
    ik = bytes([1]) + bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    out.append(H(b"pqratchet_kt_v1_Commitment", bytes([7]) * 32, bytes([5]), b"alice",
                 (3).to_bytes(4, "big"), len(ik).to_bytes(4, "big"), ik).hex())
    # empty[256] (SPEC §27.2).
    E = [H(b"\x12")]
    for _ in range(256):
        E.append(H(b"\x11", E[-1], E[-1]))
    out.append(E[256].hex())
    # A 3-leaf log tree, RFC 9162 (SPEC §27.3), leaves as in SPEC §27.2.
    # Leaf 2 records a key transition whose log hash is 05..05 (SPEC §27.12).
    l = [H(b"\x00", i.to_bytes(8, "big"), bytes([i]) * 32,
           b"\x01" + bytes([5]) * 32 if i == 2 else b"\x00") for i in (1, 2, 3)]
    out.append(H(b"\x01", H(b"\x01", l[0], l[1]), l[2]).hex())
    # A prefix tree with keys 00..00 and 80..80 (SPEC §27.4).
    def single(k, c, depth):
        n = H(b"\x10", k, c)
        for d in range(255, depth - 1, -1):
            sib = E[255 - d]
            n = H(b"\x11", sib, n) if bit(k, d) else H(b"\x11", n, sib)
        return n
    out.append(H(b"\x11", single(bytes(32), bytes([1]) * 32, 1),
                 single(bytes([0x80]) * 32, bytes([2]) * 32, 1)).hex())
    # TreeHeadTBS (SPEC §27.5).
    # key_id = 04..04, tree_size = 3, root = 09..09.
    out.append((b"pqratchet_kt_v3_TreeHead" + (0xF001).to_bytes(2, "big") + bytes([4]) * 32
                + (3).to_bytes(8, "big") + bytes([9]) * 32).hex())
    # AuditorTreeHeadTBS (SPEC §27.13): auditor id 05..05 over that head,
    # checked_through_ms = 7.
    out.append((b"pqratchet_kt_v3_AuditorTreeHead" + (0xF001).to_bytes(2, "big") + bytes([5]) * 32
                + bytes.fromhex(out[-1]) + (7).to_bytes(8, "big")).hex())
    return out


def frozen():
    src = (pathlib.Path(__file__).resolve().parent.parent / "src" / "types.rs").read_text()
    block = src[src.index("let want = ["):]
    block = block[:block.index("];")]
    return re.findall(r'"([0-9a-f]+)"', block)


def main():
    got, want = compute(), frozen()
    if len(want) != len(got):
        print(f"expected {len(got)} frozen vectors in types.rs, found {len(want)}")
        return 1
    bad = 0
    for i, (g, w) in enumerate(zip(got, want)):
        ok = g == w
        bad += not ok
        print(f"vector {i}: {'ok' if ok else 'MISMATCH'}")
        if not ok:
            print(f"  python: {g}\n  rust:   {w}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
