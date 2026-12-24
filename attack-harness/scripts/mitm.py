#!/usr/bin/env python3
"""Frame-aware TCP man-in-the-middle for the cryptarch chat demo.
usage: mitm.py MODE   (listens 127.0.0.1:7001 -> forwards to 127.0.0.1:7000)
modes: passive | flip | replay | reorder | drop | truncate | dupfirst
Frames: type(1) | len u32 BE | payload ; types 1=HELLO 2=BUNDLE 3=MSG
"""
import socket, struct, sys, threading, random, time
MODE = sys.argv[1]
LOG = open(f"{__import__('os').environ.get('ATTACK_OUT', '.')}/mitm-{MODE}.log", "w")
CAP = {}
def log(*a):
    s = " ".join(str(x) for x in a); LOG.write(s + "\n"); LOG.flush()

def recvn(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: raise EOFError
        b += c
    return b

def frames(s):
    while True:
        h = recvn(s, 5); ln = struct.unpack(">I", h[1:])[0]
        yield h[0], recvn(s, ln)

def send(s, t, p): s.sendall(bytes([t]) + struct.pack(">I", len(p)) + p)

def pump(src, dst, name):
    msgs = 0; held = None
    try:
        for t, p in frames(src):
            log(name, "type", t, "len", len(p), p[:8].hex())
            if t == 1: CAP.setdefault(name + "_hello", p)
            if t == 3:
                msgs += 1
                if MODE == "flip" and msgs >= 2:
                    q = bytearray(p); i = random.randrange(len(q)); q[i] ^= 1 << random.randrange(8)
                    log(name, "FLIPPED byte", i, "of msg #", msgs); p = bytes(q)
                elif MODE == "replay" and msgs >= 2:
                    send(dst, t, p); log(name, "REPLAYED msg #", msgs)
                elif MODE == "reorder":
                    if held is None and msgs % 2 == 0: held = (t, p); log(name, "HELD msg #", msgs); continue
                    if held is not None:
                        send(dst, t, p); send(dst, *held); held = None; log(name, "released reordered"); continue
                elif MODE == "drop" and msgs % 2 == 0:
                    log(name, "DROPPED msg #", msgs); continue
                elif MODE == "truncate" and msgs >= 2:
                    p = p[: len(p) // 2]; log(name, "TRUNCATED msg #", msgs)
                elif MODE == "dupfirst" and msgs == 1:
                    send(dst, t, p); log(name, "DUPLICATED first (prekey) msg")
            send(dst, t, p)
    except Exception as e:
        log(name, "closed:", repr(e))
    finally:
        for s in (src, dst):
            try: s.shutdown(socket.SHUT_RDWR)
            except Exception: pass

def handle(c):
    u = socket.create_connection(("127.0.0.1", 7000))
    threading.Thread(target=pump, args=(c, u, "A->B"), daemon=True).start()
    pump(u, c, "B->A")

srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 7001)); srv.listen(8)
log("mitm", MODE, "ready")
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
