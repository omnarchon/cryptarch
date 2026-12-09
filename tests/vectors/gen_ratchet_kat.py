# Independent re-implementation of pqratchet's Double Ratchet KDFs and
# message format, using Python's hmac/hashlib and pyca/cryptography.
# Writes the expected bytes checked by tests/ratchet.rs
# `independent_known_answer_test`:
#   python3 tests/vectors/gen_ratchet_kat.py > tests/vectors/ratchet_independent_kat.txt
import hmac,hashlib,struct
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization as s
def pub(k): return k.public_key().public_bytes(s.Encoding.Raw,s.PublicFormat.Raw)
def hkdf(salt,ikm,info,L):
    prk=hmac.new(salt or b'\0'*32,ikm,hashlib.sha256).digest(); t=b'';o=b'';i=1
    while len(o)<L: t=hmac.new(prk,t+info+bytes([i]),hashlib.sha256).digest();o+=t;i+=1
    return o[:L]
kdf_rk=lambda rk,d:(lambda o:(o[:32],o[32:]))(hkdf(rk,d,b"pqratchet_DoubleRatchet_RootKey",64))
kdf_ck=lambda ck:(hmac.new(ck,b'\x02',hashlib.sha256).digest(),hmac.new(ck,b'\x01',hashlib.sha256).digest())
def enc(mk,ad,dh,pn,n,pt):
    h=dh+struct.pack('>II',pn,n); o=hkdf(None,mk,b"pqratchet_DoubleRatchet_MessageKey",44)
    return h+ChaCha20Poly1305(o[:32]).encrypt(o[32:],pt,struct.pack('>I',len(ad))+ad+h)
A=X25519PrivateKey.from_private_bytes(b'\x11'*32); B=X25519PrivateKey.from_private_bytes(b'\x22'*32)
sk=b'\x33'*32; ad=b'\x44'*64
rk,cks=kdf_rk(sk,A.exchange(B.public_key()))
cks,mk=kdf_ck(cks); m1=enc(mk,ad,pub(A),0,0,b"hello Bob")
# Bob receives: rk,ckr=KDF(sk, DH(B,A)); new key B2=0x55
rkb,ckr=kdf_rk(sk,B.exchange(A.public_key()))
B2=X25519PrivateKey.from_private_bytes(b'\x55'*32)
rkb,cksb=kdf_rk(rkb,B2.exchange(A.public_key()))
cksb,mk=kdf_ck(cksb); m2=enc(mk,ad,pub(B2),0,0,b"hi Alice")
print(m1.hex()); print(m2.hex())
