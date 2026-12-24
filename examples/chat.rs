//! A tiny end-to-end encrypted chat between two terminals.
//!
//! ```text
//! terminal 1:  cargo run --example chat -- listen  bob
//! terminal 2:  cargo run --example chat -- connect alice
//! ```
//!
//! Options (after the name): `--addr 127.0.0.1:7000` (default),
//! `--dir ./chat-data` (default), and `--pq` (connect side, needs
//! `--features experimental-spqr`): start the session with the
//! **experimental** post-quantum Triple Ratchet, so fresh ML-KEM-768 secrets
//! keep being mixed in as you chat:
//!
//! ```text
//! terminal 1:  cargo run --features experimental-spqr --example chat -- listen  bob
//! terminal 2:  cargo run --features experimental-spqr --example chat -- connect alice --pq
//! ```
//!
//! Type a line and press Enter to send it.
//! Commands: `/safety` shows the safety number, `/info` shows session
//! state, `/quit` leaves. Quit and restart either side: the conversation
//! carries on from the encrypted session saved on disk.
//!
//! The listener plays the part of the key server too: it hands each new
//! connection a prekey bundle with fresh one-time prekeys. Everything that
//! crosses the socket is in the versioned `pqratchet::wire` format.
//!
//! **Demo only.** HELLO is only a claim, so the listener makes the connector
//! sign a fresh challenge (`Purpose::ConnectionChallenge`) before it creates
//! or saves anything for it: nobody can occupy the chat as a contact whose
//! key they do not hold, and unauthenticated connections no longer grow the
//! prekey file. The demo is still first-contact (any new identity may
//! connect), so a stranger with a key of their own can still take the single
//! chat slot; the listener limits that (a short HELLO timeout, a 60 s limit
//! before the first decryptable message, a cap on unused one-time prekeys)
//! but is not hardened against a determined denial of service. The storage key is kept in a plain file next to the data,
//! there is no account system, and nothing checks who is on the other end
//! except the safety number you compare yourself. Experimental, unaudited:
//! do not use to protect real people.

use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::Instant;

use pqratchet::handshake::{PreKeyBundle, PreKeyOptions, PreKeySecrets};
use pqratchet::keys::Purpose;
use pqratchet::wire;
use pqratchet::{Error, IdentityKey, IdentityKeyPair, Session, StorageKey};

type Rng = rand_core::UnwrapErr<getrandom::SysRng>;
type BoxResult<T> = Result<T, Box<dyn core::error::Error>>;

fn rng() -> Rng {
    rand_core::UnwrapErr(getrandom::SysRng)
}

// ---------- framing: type (1) | length u32 BE | payload ----------

const HELLO: u8 = 1; // payload: our encoded identity key, Enc(IK) (33 or 1985 bytes)
const BUNDLE: u8 = 2; // payload: wire-encoded prekey bundle
const MSG: u8 = 3; // payload: wire-encoded message
const CHALLENGE: u8 = 4; // payload: 32 random bytes the connector must sign
const PROOF: u8 = 5; // payload: identity signature over `challenge_body`
// v2 prekey messages add up to ~7 KB of handshake data (SPEC §26.5).
const MAX_FRAME: usize = wire::MAX_CIPHERTEXT_LEN + 16384;
/// How long the listener waits for a new connection's HELLO. Connections are
/// greeted one at a time, so this is also how long one silent connection can
/// delay everyone behind it.
const HELLO_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(3);
/// How long the listener keeps a connection that has not yet delivered one
/// message it could decrypt. HELLO proves nothing (it is just a public key),
/// so without this limit anyone who can open a socket could hold the single
/// chat slot forever and lock the real contact out.
const UNPROVEN_CONN_LIMIT: core::time::Duration = core::time::Duration::from_secs(60);
/// Most unused one-time prekeys the listener keeps. Each new connection is
/// handed a fresh one and a copy of the secrets is saved to disk, so without
/// a cap anyone could make that file grow without limit. Past the cap new
/// connections get the base bundle (signed prekey and last-resort KEM key,
/// no one-time prekey).
const MAX_UNUSED_ONE_TIME_PREKEYS: usize = 64;

/// What the connector signs to prove it holds its identity: the listener's
/// fresh challenge, bound to both identities so the proof cannot be replayed
/// to another listener or on behalf of another identity.
fn challenge_body(challenge: &[u8], listener: &IdentityKey, connector: &IdentityKey) -> Vec<u8> {
    let mut body = challenge.to_vec();
    body.extend_from_slice(&listener.to_bytes());
    body.extend_from_slice(&connector.to_bytes());
    body
}

fn send_frame(s: &mut TcpStream, kind: u8, payload: &[u8]) -> io::Result<()> {
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(kind);
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    s.write_all(&buf)
}

fn read_frame(s: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    s.read_exact(&mut head)?;
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut payload = vec![0u8; len];
    s.read_exact(&mut payload)?;
    Ok((head[0], payload))
}

// ---------- on-disk state (each blob encrypted with the storage key) ----------

struct Store {
    dir: PathBuf,
    key: StorageKey,
}

impl Store {
    fn open(dir: &Path) -> BoxResult<Self> {
        fs::create_dir_all(dir.join("sessions"))?;
        let key_path = dir.join("storage.key");
        let key = match fs::read(&key_path) {
            Ok(b) => StorageKey::from_bytes(b.as_slice().try_into().map_err(|_| "bad storage.key")?),
            Err(_) => {
                let k = StorageKey::generate(&mut rng());
                write_atomic(&key_path, k.to_bytes().as_ref())?;
                k
            }
        };
        Ok(Self { dir: dir.to_path_buf(), key })
    }

    fn identity(&self) -> BoxResult<IdentityKeyPair> {
        let p = self.dir.join("identity.bin");
        if let Ok(b) = fs::read(&p) {
            return Ok(IdentityKeyPair::import_encrypted(&self.key, &b)?);
        }
        let id = IdentityKeyPair::generate(&mut rng());
        write_atomic(&p, &id.export_encrypted(&self.key, &mut rng())?)?;
        Ok(id)
    }

    fn session_path(&self, peer: &IdentityKey) -> PathBuf {
        // Hybrid identities are 1985 bytes: name the file after a hash of the key.
        let name = pqratchet::primitives::hash::sha256(&[&peer.to_bytes()]);
        self.dir.join("sessions").join(format!("{}.bin", hex::encode(name)))
    }

    fn load_session(&self, peer: &IdentityKey) -> BoxResult<Option<Session>> {
        match fs::read(self.session_path(peer)) {
            Ok(b) => Ok(Some(Session::import_encrypted(&self.key, &b, &mut rng())?)),
            Err(_) => Ok(None),
        }
    }

    /// Overwrite the saved session. Called after every encrypt / decrypt:
    /// an older copy must never be restored (it would reuse keys).
    fn save_session(&self, s: &Session) -> BoxResult<()> {
        Ok(write_atomic(&self.session_path(s.remote_identity()), &s.export_encrypted(&self.key, &mut rng())?)?)
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(tmp, path)
}

/// Bob's prekeys plus the public "base" bundle (signed prekey and
/// last-resort KEM key) from which fresh bundles are made.
struct Prekeys {
    secrets: PreKeySecrets,
    base: PreKeyBundle,
}

impl Prekeys {
    fn load_or_create(store: &Store, id: &IdentityKeyPair) -> BoxResult<Self> {
        let (sp, bp) = (store.dir.join("prekeys.bin"), store.dir.join("bundle-base.bin"));
        if let (Ok(s), Ok(b)) = (fs::read(&sp), fs::read(&bp)) {
            return Ok(Self {
                secrets: PreKeySecrets::import_encrypted(&store.key, &s)?,
                base: wire::decode_bundle(&b)?,
            });
        }
        let opts = PreKeyOptions { one_time_prekeys: 0, kem_one_time_prekeys: 0 };
        let (mut upload, secrets) = PreKeySecrets::generate(id, opts, &mut rng());
        let base = upload.next_bundle();
        write_atomic(&bp, &wire::encode_bundle(&base))?;
        let me = Self { secrets, base };
        me.save(store)?;
        Ok(me)
    }

    fn save(&self, store: &Store) -> BoxResult<()> {
        Ok(write_atomic(&store.dir.join("prekeys.bin"), &self.secrets.export_encrypted(&store.key, &mut rng())?)?)
    }

    /// A bundle with a fresh X25519 and a fresh ML-KEM one-time prekey.
    fn fresh_bundle(&mut self, store: &Store, id: &IdentityKeyPair) -> BoxResult<Vec<u8>> {
        if self.secrets.one_time_prekey_count() >= MAX_UNUSED_ONE_TIME_PREKEYS
            || self.secrets.kem_one_time_prekey_count() >= MAX_UNUSED_ONE_TIME_PREKEYS
        {
            return Ok(wire::encode_bundle(&self.base));
        }
        let mut b = self.base.clone();
        b.one_time_prekey = self.secrets.add_one_time_prekeys(1, &mut rng()).pop();
        if let Some(k) = self.secrets.add_kem_one_time_prekeys(id, 1, &mut rng()).pop() {
            b.kem_prekey = k;
        }
        self.save(store)?;
        Ok(wire::encode_bundle(&b))
    }
}

// ---------- the chat loop ----------

enum Event {
    Line(String),
    /// A frame from connection number `.0`.
    Frame(u64, u8, Vec<u8>),
    Closed(u64),
    /// Listener only: a new incoming connection.
    Incoming(TcpStream),
}

struct Chat<'a> {
    store: &'a Store,
    me: &'a IdentityKeyPair,
    peer: IdentityKey,
    session: Option<Session>,
    /// Connector only: the bundle to start a session from, if we have none.
    bundle: Option<PreKeyBundle>,
    /// Listener only: prekeys for accepting a new session.
    prekeys: Option<&'a mut Prekeys>,
    /// Connector only: start new sessions with the post-quantum ratchet.
    pq: bool,
    /// Whether the peer has delivered a message we could decrypt on this
    /// connection (the only proof of who is on the other end).
    proven: bool,
}

fn describe(s: &Session) -> &'static str {
    if s.has_pq_ratchet() {
        "PQXDH: X25519 + ML-KEM-1024, then the EXPERIMENTAL post-quantum Triple Ratchet (ML-KEM-768)"
    } else {
        "PQXDH: X25519 + ML-KEM-1024"
    }
}

fn short(k: &IdentityKey) -> String {
    hex::encode(&k.to_bytes()[..6])
}

impl Chat<'_> {
    fn announce_safety(&self) {
        if let Some(s) = &self.session {
            println!("* safety number: {}", s.safety_number());
            println!("*   compare it with your contact (in person or on a call) to rule out a man-in-the-middle");
        }
    }

    fn send(&mut self, stream: &mut TcpStream, text: &str) -> BoxResult<()> {
        let bytes = match (&mut self.session, &self.bundle) {
            (Some(s), _) => s.encrypt(text.as_bytes())?,
            (None, Some(bundle)) => {
                let (s, bytes) = start_session(self.me, bundle, text.as_bytes(), self.pq)?;
                println!("* new session started ({})", describe(&s));
                self.session = Some(s);
                self.announce_safety();
                bytes
            }
            (None, None) => {
                println!("* wait for your contact to write first");
                return Ok(());
            }
        };
        if let Some(s) = &self.session {
            self.store.save_session(s)?;
        }
        let kind = if wire::kind(&bytes)? == wire::Kind::PreKeyMessage { "prekey message" } else { "message" };
        println!("  [sent {kind}, {} bytes encrypted]", bytes.len());
        send_frame(stream, MSG, &bytes)?;
        Ok(())
    }

    fn receive(&mut self, bytes: &[u8]) -> BoxResult<()> {
        let result = match &mut self.session {
            Some(s) => s.decrypt(bytes, &mut rng()),
            None => Err(Error::WrongSession),
        };
        let text = match result {
            Ok(t) => t,
            Err(Error::WrongSession) => {
                // No session yet, or the peer started over.
                let Some(prekeys) = self.prekeys.as_deref_mut() else {
                    return Err("unexpected prekey message".into());
                };
                // Anything wrong with a prekey message (corrupted on the way,
                // forged, or for a session we do not have) is refused like any
                // other bad message: it must not end the connection, or one
                // flipped bit on the network would drop the chat.
                let initial = match wire::decode_incoming(bytes) {
                    Ok(incoming) => incoming.initial().cloned(),
                    Err(e) => {
                        println!("* refused an incoming message: {e}");
                        return Ok(());
                    }
                };
                let Some(initial) = initial else {
                    println!("* refused an incoming message: not for a session we have");
                    return Ok(());
                };
                if initial.identity != self.peer {
                    println!("* refused a prekey message from a different identity than announced");
                    return Ok(());
                }
                let restarted = self.session.is_some();
                let (s, t) = match Session::accept(self.me, &mut prekeys.secrets, bytes, &mut rng()) {
                    Ok(r) => r,
                    Err(e) => {
                        println!("* refused an incoming prekey message: {e}");
                        return Ok(());
                    }
                };
                prekeys.save(self.store)?;
                println!("* {} session accepted ({})", if restarted { "NEW" } else { "new" }, describe(&s));
                if restarted {
                    println!("* warning: your contact started over; check the safety number again");
                }
                self.session = Some(s);
                self.announce_safety();
                t
            }
            Err(e) => {
                println!("* refused an incoming message: {e}");
                return Ok(());
            }
        };
        if let Some(s) = &self.session {
            self.store.save_session(s)?;
        }
        self.proven = true;
        println!("{}> {}", short(&self.peer), String::from_utf8_lossy(&text));
        Ok(())
    }
}

/// Returns `true` if the user typed `/quit`, `false` if the peer left.
fn run(
    conn: u64,
    mut stream: TcpStream,
    mut chat: Chat<'_>,
    lines: &mpsc::Receiver<Event>,
    tx: mpsc::Sender<Event>,
) -> BoxResult<bool> {
    let mut reader = stream.try_clone()?;
    thread::spawn(move || {
        loop {
            match read_frame(&mut reader) {
                Ok((k, p)) => {
                    if tx.send(Event::Frame(conn, k, p)).is_err() {
                        break;
                    }
                }
                Err(_) => {
                    let _ = tx.send(Event::Closed(conn));
                    break;
                }
            }
        }
    });
    println!("* connected to {} — type to chat, /safety, /info, /quit", short(&chat.peer));
    chat.announce_safety();
    let started = Instant::now();
    loop {
        // The listener drops a connection that never proves itself (see
        // UNPROVEN_CONN_LIMIT); the connector, and proven peers, may idle.
        let ev = if chat.prekeys.is_some() && !chat.proven {
            match lines.recv_timeout(UNPROVEN_CONN_LIMIT.saturating_sub(started.elapsed())) {
                Ok(ev) => ev,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    println!(
                        "* dropped a connection that sent no valid message within {}s",
                        UNPROVEN_CONN_LIMIT.as_secs()
                    );
                    return Ok(false);
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        } else {
            match lines.recv() {
                Ok(ev) => ev,
                Err(_) => break,
            }
        };
        match ev {
            Event::Line(l) if l == "/quit" => return Ok(true),
            Event::Line(l) if l == "/safety" => {
                if chat.session.is_none() {
                    println!("* no session yet");
                }
                chat.announce_safety();
            }
            Event::Line(l) if l == "/info" => match &chat.session {
                Some(s) => {
                    match s.pq_epoch() {
                        Some(e) => println!("* post-quantum ratchet: ON, {e} ML-KEM exchange(s) completed so far"),
                        None => println!("* post-quantum ratchet: off (classic Double Ratchet after PQXDH)"),
                    }
                    println!("* {s:?}");
                }
                None => println!("* no session yet"),
            },
            Event::Line(l) if l.is_empty() => {}
            Event::Line(l) => chat.send(&mut stream, &l)?,
            Event::Frame(c, _, _) | Event::Closed(c) if c != conn => {} // from an old connection
            Event::Incoming(_) => println!("* refused a second connection (one chat at a time)"),
            Event::Frame(_, MSG, p) => chat.receive(&p)?,
            Event::Frame(_, k, _) => println!("* ignoring unexpected frame type {k}"),
            Event::Closed(_) => {
                println!("* the other side left");
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn spawn_stdin(tx: mpsc::Sender<Event>) {
    thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if tx.send(Event::Line(line.trim().to_string())).is_err() {
                break;
            }
        }
        let _ = tx.send(Event::Line("/quit".into()));
    });
}

fn listen(store: &Store, addr: &str) -> BoxResult<()> {
    let me = store.identity()?;
    let mut prekeys = Prekeys::load_or_create(store, &me)?;
    let listener = TcpListener::bind(addr)?;
    println!("* you are {} — waiting on {addr} (/quit to stop)", short(me.public()));
    let (tx, rx) = mpsc::channel();
    spawn_stdin(tx.clone());
    let accept_tx = tx.clone();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if accept_tx.send(Event::Incoming(stream)).is_err() {
                break;
            }
        }
    });
    let mut conn = 0u64;
    while let Ok(ev) = rx.recv() {
        let mut stream = match ev {
            Event::Incoming(s) => s,
            Event::Line(l) if l == "/quit" => break,
            Event::Line(l) if !l.is_empty() => {
                println!("* no one is connected yet");
                continue;
            }
            _ => continue,
        };
        // A connection that closes early, sends garbage or stays silent is
        // dropped; it must not stop the listener or block it for good.
        let peer = match greet(&mut stream, &me, store, &mut prekeys) {
            Ok(peer) => peer,
            Err(e) => {
                println!("* dropped a connection before it said hello: {e}");
                continue;
            }
        };
        let session = store.load_session(&peer)?;
        let chat =
            Chat { store, me: &me, peer, session, bundle: None, prekeys: Some(&mut prekeys), pq: false, proven: false };
        conn += 1;
        match run(conn, stream, chat, &rx, tx.clone()) {
            Ok(true) => break,
            Ok(false) => {}
            Err(e) => println!("* connection ended: {e}"),
        }
        println!("* waiting for the next connection on {addr} (/quit to stop)");
    }
    Ok(())
}

/// Listener side of the opening: read the peer's HELLO (with a timeout),
/// answer with ours and a fresh prekey bundle. Returns the peer's identity.
fn greet(stream: &mut TcpStream, me: &IdentityKeyPair, store: &Store, prekeys: &mut Prekeys) -> BoxResult<IdentityKey> {
    stream.set_read_timeout(Some(HELLO_TIMEOUT))?;
    let (k, hello) = read_frame(stream)?;
    if k != HELLO {
        return Err("expected hello".into());
    }
    // Enc(IK): 33 bytes for a classic identity, 1985 for a hybrid one.
    let peer = IdentityKey::from_bytes(&hello)?;
    send_frame(stream, HELLO, &me.public().to_bytes())?;
    // HELLO is only a claim: make the peer sign a fresh challenge before
    // anything is done on its behalf (no prekey is made or saved until then,
    // and `connected to <id>` below is true).
    let mut challenge = [0u8; 32];
    rand_core::Rng::fill_bytes(&mut rng(), &mut challenge);
    send_frame(stream, CHALLENGE, &challenge)?;
    let (k, proof) = read_frame(stream)?;
    stream.set_read_timeout(None)?;
    if k != PROOF {
        return Err("expected proof".into());
    }
    let signature = peer.signature_from_slice(&proof)?;
    peer.verify(Purpose::ConnectionChallenge, &challenge_body(&challenge, me.public(), &peer), &signature)
        .map_err(|_| "peer did not prove it holds the identity it claimed")?;
    send_frame(stream, BUNDLE, &prekeys.fresh_bundle(store, me)?)?;
    Ok(peer)
}

#[cfg(feature = "experimental-spqr")]
fn start_session(me: &IdentityKeyPair, bundle: &PreKeyBundle, text: &[u8], pq: bool) -> BoxResult<(Session, Vec<u8>)> {
    Ok(if pq {
        Session::initiate_pq(me, bundle, text, &mut rng())?
    } else {
        Session::initiate(me, bundle, text, &mut rng())?
    })
}

#[cfg(not(feature = "experimental-spqr"))]
fn start_session(me: &IdentityKeyPair, bundle: &PreKeyBundle, text: &[u8], pq: bool) -> BoxResult<(Session, Vec<u8>)> {
    if pq {
        return Err("--pq needs: cargo run --features experimental-spqr --example chat ...".into());
    }
    Ok(Session::initiate(me, bundle, text, &mut rng())?)
}

fn connect(store: &Store, addr: &str, pq: bool) -> BoxResult<()> {
    let me = store.identity()?;
    println!("* you are {} — connecting to {addr}", short(me.public()));
    let mut stream = TcpStream::connect(addr)?;
    send_frame(&mut stream, HELLO, &me.public().to_bytes())?;
    let (k, hello) = read_frame(&mut stream)?;
    if k != HELLO {
        return Err("expected hello".into());
    }
    // Enc(IK): 33 bytes for a classic identity, 1985 for a hybrid one.
    let peer = IdentityKey::from_bytes(&hello)?;
    let (k, challenge) = read_frame(&mut stream)?;
    if k != CHALLENGE || challenge.len() != 32 {
        return Err("expected a challenge".into());
    }
    let proof = me.sign_connection_challenge(&challenge_body(&challenge, &peer, me.public()), &mut rng())?;
    send_frame(&mut stream, PROOF, &proof.to_bytes())?;
    let (k, bundle) = read_frame(&mut stream)?;
    if k != BUNDLE {
        return Err("expected bundle".into());
    }
    let bundle = wire::decode_bundle(&bundle)?;
    if bundle.identity != peer {
        return Err("bundle identity does not match".into());
    }
    let session = store.load_session(&peer)?;
    match &session {
        None if pq => println!(
            "* no saved session with {} — your first message starts one with the post-quantum ratchet",
            short(&peer)
        ),
        None => println!("* no saved session with {} — your first message starts one", short(&peer)),
        Some(s) => println!("* resuming the saved session with {} ({})", short(&peer), describe(s)),
    }
    let (tx, rx) = mpsc::channel();
    spawn_stdin(tx.clone());
    let chat = Chat { store, me: &me, peer, session, bundle: Some(bundle), prekeys: None, pq, proven: false };
    run(1, stream, chat, &rx, tx).map(|_| ())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = "usage: chat (listen|connect) <name> [--addr HOST:PORT] [--dir DIR] [--pq]";
    if args.len() < 2 {
        eprintln!("{usage}");
        std::process::exit(2);
    }
    let (mode, name) = (args[0].as_str(), args[1].as_str());
    let mut addr = "127.0.0.1:7000".to_string();
    let mut dir = PathBuf::from("chat-data");
    let mut pq = false;
    let mut it = args[2..].iter();
    while let Some(a) = it.next() {
        if a == "--pq" {
            pq = true;
            continue;
        }
        match (a.as_str(), it.next()) {
            ("--addr", Some(v)) => addr = v.clone(),
            ("--dir", Some(v)) => dir = PathBuf::from(v),
            _ => {
                eprintln!("{usage}");
                std::process::exit(2);
            }
        }
    }
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        eprintln!("name must be letters, digits, - or _");
        std::process::exit(2);
    }
    println!("pqratchet chat demo — EXPERIMENTAL, NOT AUDITED, do not use to protect real people");
    let result = Store::open(&dir.join(name)).and_then(|store| match mode {
        "listen" => listen(&store, &addr),
        "connect" => connect(&store, &addr, pq),
        _ => Err(usage.into()),
    });
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
