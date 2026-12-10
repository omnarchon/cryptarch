"""Bad-network interop run of pqratchet's chat demo.

Runs the listener ("bob") and connector ("alice") as two processes with
separate state directories, joined through a fault-injecting TCP proxy that
understands the demo's framing (type u8 | len u32 BE | payload). On MSG
frames the proxy drops, duplicates, delays/reorders, corrupts, truncates and
replays; it adds latency jitter and cuts the TCP connection at random, after
which alice is restarted and must resume her saved session from disk. Bob is
also restarted part way through.

Checks: every line a side prints as received was sent by the other side and
is shown at most once; no tampered/replayed frame is ever shown; and after
the chaos a clean final exchange works in both directions.

    python3 badnet.py /path/to/target/release/examples/chat [--pq] [--rounds N] [--seed S]
"""
import argparse, os, random, re, shutil, socket, subprocess, sys, tempfile, threading, time

ap = argparse.ArgumentParser()
ap.add_argument("chat")
ap.add_argument("--pq", action="store_true")
ap.add_argument("--rounds", type=int, default=12)
ap.add_argument("--msgs", type=int, default=25, help="messages per side per round")
ap.add_argument("--seed", type=int, default=1)
args = ap.parse_args()
rnd = random.Random(args.seed)

BOB_PORT, PROXY_PORT = 47000 + args.seed % 1000, 48000 + args.seed % 1000
MSG = 3
stats = {k: 0 for k in "passed dropped duplicated delayed corrupted truncated replayed cuts".split()}
injected = set()  # payloads we tampered with or replayed (must never be shown)


class Proc:
    def __init__(self, name, argv):
        self.name, self.lines, self.lock = name, [], threading.Lock()
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            with self.lock:
                self.lines.append(line.rstrip("\n"))

    def say(self, text):
        try:
            self.p.stdin.write(text + "\n"); self.p.stdin.flush()
        except (BrokenPipeError, ValueError):
            pass

    def wait_for(self, pat, timeout=15, start=0):
        end = time.time() + timeout
        while time.time() < end:
            with self.lock:
                for l in self.lines[start:]:
                    if re.search(pat, l):
                        return l
            if self.p.poll() is not None:
                break
            time.sleep(0.02)
        return None

    def stop(self):
        self.say("/quit")
        try:
            self.p.wait(5)
        except subprocess.TimeoutExpired:
            self.p.kill()


def read_exact(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise ConnectionError
        b += c
    return b


def frame(kind, payload):
    return bytes([kind]) + len(payload).to_bytes(4, "big") + payload


class Proxy:
    """One TCP connection pair at a time; faults on MSG frames."""

    def __init__(self):
        self.ls = socket.socket(); self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ls.bind(("127.0.0.1", PROXY_PORT)); self.ls.listen(4)
        self.history = {0: [], 1: []}
        self.conns = []
        threading.Thread(target=self._accept, daemon=True).start()

    def cut(self):
        stats["cuts"] += 1
        for s in self.conns:
            try:
                s.shutdown(socket.SHUT_RDWR); s.close()
            except OSError:
                pass
        self.conns = []

    def _accept(self):
        while True:
            c, _ = self.ls.accept()
            u = socket.create_connection(("127.0.0.1", BOB_PORT))
            self.conns = [c, u]
            for d, (src, dst) in enumerate([(c, u), (u, c)]):
                threading.Thread(target=self._pump, args=(d, src, dst), daemon=True).start()

    def _pump(self, d, src, dst):
        held = []
        lock = threading.Lock()

        def send(b):
            with lock:
                dst.sendall(b)

        try:
            while True:
                head = read_exact(src, 5)
                payload = read_exact(src, int.from_bytes(head[1:], "big"))
                if head[0] != MSG:
                    send(head + payload); continue
                time.sleep(rnd.uniform(0, 0.01))  # jitter
                r = rnd.random()
                out = []
                if r < 0.10:
                    stats["dropped"] += 1
                elif r < 0.18:
                    stats["duplicated"] += 1; out = [payload, payload]
                elif r < 0.30:
                    stats["delayed"] += 1; held.append(payload)
                elif r < 0.36:
                    stats["corrupted"] += 1
                    bad = bytearray(payload); i = rnd.randrange(len(bad)); bad[i] ^= 1 << rnd.randrange(8)
                    injected.add(bytes(bad)); out = [bytes(bad), payload]
                elif r < 0.40:
                    stats["truncated"] += 1
                    cut = payload[: rnd.randrange(len(payload))]; injected.add(cut); out = [cut, payload]
                elif r < 0.45 and self.history[d]:
                    stats["replayed"] += 1; out = [rnd.choice(self.history[d]), payload]
                else:
                    stats["passed"] += 1; out = [payload]
                # Release delayed frames out of order, sometimes.
                if held and rnd.random() < 0.3:
                    out.append(held.pop(rnd.randrange(len(held))))
                for p in out:
                    send(frame(MSG, p))
                self.history[d].append(payload)
        except (ConnectionError, OSError):
            pass


def main():
    work = tempfile.mkdtemp(prefix="badnet-")
    sent = {"alice": [], "bob": []}
    bob_argv = [args.chat, "listen", "bob", "--addr", f"127.0.0.1:{BOB_PORT}", "--dir", f"{work}/bob"]
    alice_argv = [args.chat, "connect", "alice", "--addr", f"127.0.0.1:{PROXY_PORT}", "--dir", f"{work}/alice"] + (["--pq"] if args.pq else [])
    bob = Proc("bob", bob_argv)
    assert bob.wait_for("waiting on"), bob.lines
    proxy = Proxy()
    alice = None
    all_lines = {"alice": [], "bob": []}
    n = 0
    for rd in range(args.rounds):
        if rd == args.rounds // 2:  # restart bob too, from disk
            bob.stop(); all_lines["bob"] += bob.lines
            bob = Proc("bob", bob_argv); assert bob.wait_for("waiting on")
        if alice is None or alice.p.poll() is not None:
            if alice:
                all_lines["alice"] += alice.lines
            alice = Proc("alice", alice_argv)
            if not alice.wait_for("connected to"):
                print("alice could not connect:", alice.lines[-5:]); alice = None; continue
            bob.wait_for("connected to", start=0)
        for i in range(args.msgs):
            n += 1
            t = f"a{n}-{rnd.randrange(10**6)}"; sent["alice"].append(t); alice.say(t)
            if rnd.random() < 0.6:
                t = f"b{n}-{rnd.randrange(10**6)}"; sent["bob"].append(t); bob.say(t)
            time.sleep(rnd.uniform(0, 0.02))
            if rnd.random() < 0.02:
                proxy.cut(); break
        time.sleep(0.5)
        if rnd.random() < 0.5:
            proxy.cut()
        time.sleep(0.3)

    # Clean final exchange (no faults): both directions must work, possibly
    # after the documented recovery (bob replies so alice ratchets).
    if alice is None or alice.p.poll() is not None:
        if alice:
            all_lines["alice"] += alice.lines
        alice = Proc("alice", alice_argv); alice.wait_for("connected to")
    global stats
    clean = {"ok": True}
    def no_faults():
        rnd.random = lambda: 0.99  # everything passes from here on
    no_faults()
    time.sleep(0.5)
    final = []
    for k in range(3):
        a0, b0 = len(alice.lines), len(bob.lines)
        ta, tb = f"FINAL-a{k}", f"FINAL-b{k}"
        alice.say(ta); fa = bob.wait_for(re.escape(ta), 10, b0)
        bob.say(tb); fb = alice.wait_for(re.escape(tb), 10, a0)
        final.append((ta, bool(fa), tb, bool(fb)))
    alice.stop(); bob.stop()
    all_lines["alice"] += alice.lines; all_lines["bob"] += bob.lines

    # ---- verdict ----
    problems = []
    recv_re = re.compile(r"^[0-9a-f]{12}> (.*)$")
    for me, other in (("alice", "bob"), ("bob", "alice")):
        shown = [m.group(1) for l in all_lines[me] if (m := recv_re.match(l))]
        for t in shown:
            if t.startswith("FINAL"):
                continue
            if t not in sent[other]:
                problems.append(f"{me} showed text {other} never sent: {t!r}")
        dups = {t for t in shown if shown.count(t) > 1}
        if dups:
            problems.append(f"{me} showed {len(dups)} message(s) twice: {sorted(dups)[:5]}")
        got = len([t for t in shown if not t.startswith('FINAL')])
        print(f"{me}: received {got}/{len(sent[other])} of {other}'s messages; "
              f"refused {sum('refused an incoming' in l for l in all_lines[me])}; "
              f"connections ended with error {sum('connection ended' in l for l in all_lines[me])}")
    reasons = {}
    for me in all_lines:
        for l in all_lines[me]:
            if "refused an incoming" in l or "connection ended" in l or "error" in l.lower():
                k = re.sub(r"[0-9a-f]{12,}", "<hex>", l)
                reasons[k] = reasons.get(k, 0) + 1
    print("faults injected:", stats)
    print("refusal / error lines:")
    for k, v in sorted(reasons.items(), key=lambda x: -x[1]):
        print(f"  {v:4d}  {k}")
    print("final clean exchange:", final)
    if not all(f[1] and f[3] for f in final):
        problems.append("final clean exchange failed")
    print("RESULT:", "PASS" if not problems else "FAIL")
    for p in problems:
        print("  -", p)
    shutil.rmtree(work, ignore_errors=True)
    return 0 if not problems else 1


sys.exit(main())
