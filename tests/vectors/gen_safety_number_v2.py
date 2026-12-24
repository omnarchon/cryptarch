#!/usr/bin/env python3
"""Independent check of hybrid-identity safety numbers (docs/SPEC.md §26.7).

Uses only Python's hashlib and the RFC 10073 test vector's public key
(tests/vectors/rfc10073/mldsa65_ed25519.json): Enc(IK) = 0x02 || pk.
Prints tests/vectors/safety_number_v2.txt (the key's 30 digits).
"""
import hashlib
import json
import pathlib

here = pathlib.Path(__file__).parent
pk = bytes.fromhex(json.loads((here / "rfc10073" / "mldsa65_ed25519.json").read_text())["pk"])
ik = b"\x02" + pk
assert len(ik) == 1985
h = hashlib.sha512(b"\x00\x02" + b"cryptarch_SafetyNumber" + ik).digest()
for _ in range(5199):
    h = hashlib.sha512(h + ik).digest()
print("".join("%05d" % (int.from_bytes(h[i:i + 5], "big") % 100000) for i in range(0, 30, 5)))
