#!/usr/bin/env python3
"""Independent check of cryptarch safety numbers (docs/SPEC.md §16).

Uses only Python's hashlib. Input: the two Ed25519 public keys (hex) that
the Rust test derives from secrets [1]*32 and [2]*32. Prints the lines of
tests/vectors/safety_number.txt.
"""
import hashlib
import sys

def half(ik: bytes) -> str:
    h = hashlib.sha512(b"\x00\x01" + b"cryptarch_SafetyNumber" + ik).digest()
    for _ in range(5199):
        h = hashlib.sha512(h + ik).digest()
    return "".join("%05d" % (int.from_bytes(h[i:i + 5], "big") % 100000) for i in range(0, 30, 5))

a, b = bytes.fromhex(sys.argv[1]), bytes.fromhex(sys.argv[2])
x, y = half(a), half(b)
print(a.hex())
print(b.hex())
print(min(x, y) + max(x, y))
print(x)
