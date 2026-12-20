#!/usr/bin/env python3
import socket, struct, time, os, sys, random
import pathlib
HELLO_PATH = os.environ.get("HELLO", str(pathlib.Path(__file__).resolve().parent.parent / "out" / "hello.bin"))
HELLO = open(HELLO_PATH, "rb").read()
ADDR = ("127.0.0.1", 7000)
def frame(t, p): return bytes([t]) + struct.pack(">I", len(p)) + p
def recvn(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: raise EOFError("closed")
        b += c
    return b
def handshake(timeout=15):
    """legit-looking client: HELLO -> expect HELLO + BUNDLE. returns seconds taken"""
    t = time.time()
    s = socket.create_connection(ADDR, timeout=timeout)
    s.sendall(frame(1, HELLO))
    h = recvn(s, 5); recvn(s, struct.unpack(">I", h[1:])[0])
    h = recvn(s, 5); recvn(s, struct.unpack(">I", h[1:])[0])
    el = time.time() - t
    s.close()
    return el
def responsive(label):
    try:
        el = handshake(); print(f"   responsive after [{label}]: yes ({el*1000:.0f} ms)")
    except Exception as e:
        print(f"   responsive after [{label}]: NO ({e!r})")
    time.sleep(0.3)

which = sys.argv[1]
if which == "garbage":
    print("T1 garbage / malformed input")
    cases = {
      "connect+close": lambda s: None,
      "5-byte header, len=0xFFFFFFFF": lambda s: s.sendall(bytes([1]) + b"\xff\xff\xff\xff"),
      "len = MAX_FRAME+1": lambda s: s.sendall(bytes([1]) + struct.pack(">I", 16384 + 70000)),
      "HELLO 1985 zero bytes": lambda s: s.sendall(frame(1, b"\x00" * 1985)),
      "HELLO valid but truncated mid-payload": lambda s: s.sendall(frame(1, HELLO)[:900]),
      "unknown frame type 0xEE": lambda s: s.sendall(frame(0xEE, b"hi")),
      "BUNDLE frame first": lambda s: s.sendall(frame(2, b"x" * 50)),
      "100 KB random bytes": lambda s: s.sendall(os.urandom(100_000)),
      "HELLO with 33-byte classic key of all 0xFF": lambda s: s.sendall(frame(1, b"\x01" + b"\xff" * 32)),
      "valid HELLO then immediate RST": lambda s: (s.sendall(frame(1, HELLO)), s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))),
    }
    for name, fn in cases.items():
        try:
            s = socket.create_connection(ADDR, timeout=3); fn(s); time.sleep(0.2); s.close()
        except Exception as e:
            print(f"   [{name}] socket error {e!r}")
        responsive(name)
elif which == "slowloris":
    n = int(sys.argv[2])
    print(f"T2 {n} silent connections, then one legit client")
    conns = [socket.create_connection(ADDR) for _ in range(n)]
    t = time.time()
    try:
        el = handshake(timeout=120); print(f"   legit client got its bundle after {time.time()-t:.1f}s")
    except Exception as e:
        print(f"   legit client failed after {time.time()-t:.1f}s: {e!r}")
elif which == "hold":
    hold = float(sys.argv[2])
    print("T3 slot hijack: attacker completes HELLO with a *throwaway public identity* and just sits there")
    s = socket.create_connection(ADDR); s.sendall(frame(1, HELLO))
    h = recvn(s, 5); recvn(s, struct.unpack(">I", h[1:])[0]); h = recvn(s, 5); recvn(s, struct.unpack(">I", h[1:])[0])
    print(f"   attacker holds the chat slot for {hold:.0f}s ...")
    time.sleep(hold)
elif which == "growth":
    k = int(sys.argv[2]); path = sys.argv[3]
    print(f"T4 {k} connect+HELLO+close cycles; watching {path}")
    first = None
    for i in range(1, k + 1):
        try:
            el = handshake(timeout=30)
        except Exception as e:
            print(f"   cycle {i} failed: {e!r}"); break
        if i in (1, 10, 50, 100, 200, 400, k) or i % 100 == 0:
            sz = os.path.getsize(path)
            print(f"   cycle {i:4d}: handshake {el*1000:7.0f} ms   prekeys.bin = {sz:>10,} bytes")
        time.sleep(0.02)
