# Metadata: what pqratchet hides, and what it cannot

**Experimental. Not audited.** v2 roadmap, Phase 6.

End-to-end encryption hides *what* people say. It does not, by itself,
hide *who* talks to *whom*, *when*, *how often* and *how much*. That
information ("metadata") is often as sensitive as the messages.

Most of it is visible to whoever runs the server, and much of it can only
be hidden with the server's help. So pqratchet does not promise metadata
privacy. It gives applications three building blocks, and this page says
plainly what each one hides and what is still visible.

## At a glance

| Who can see it | Without Phase 6 | With padding | With sealed sender too | Still needs the app or server |
|---|---|---|---|---|
| Exact length of each message | Server, network | Only the size bucket | Only the size bucket | |
| Prekey message vs. ordinary message | Server, network | Server, network | Only the size bucket (prekey messages are larger) | A large `Padding::Block` for envelopes |
| Sender's identity key, in prekey messages | Server, network | Server, network | Recipient only, but its **type** shows in the envelope size (see below) | A large `Padding::Block` for envelopes |
| Whether the initiator signed the handshake | Server, network | Server, network | Envelope size (see below) | A large `Padding::Block` for envelopes |
| Ratchet header (links messages to one conversation, counts messages per turn) | Server, network | Server, network | Recipient only; with the Triple Ratchet, whether a message carries an ML-KEM chunk still shows in its size | A large `Padding::Block` for envelopes |
| Who sent a message, from the message bytes | Server | Server | Recipient only | |
| Who sent a message, from the connection (account, IP address, push token) | Server, network | Server, network | Server, network | Anonymous delivery, Tor or a mixnet |
| Who receives a message | Server | Server | Server (recipient key id) | Private information retrieval, mixnets |
| When messages are sent and how many | Server, network | Server, network | Server, network | Cover traffic **policy** (timing is the app's) |
| Who is in a group, how big it is | (no groups yet) | | | Phase 5, and the delivery service |
| Who has whose contact details | Server, if contacts are uploaded | | | Private contact discovery |
| IP addresses, device type, app version | Server, network | Server, network | Server, network | Tor, proxies, uniform clients |

"Network" means anyone on the path between a device and the server, if the
app does not also use TLS; with TLS it is the server alone.

## 1. Padding (on by default for hybrid identities)

*A session restored from saved state sends messages of kind `0x08`/`0x09`
carrying a 32-byte restore salt until its next ratchet step (SPEC §30.4), so
such a message is 32 bytes longer (350 instead of 318) and distinguishable
from the others; an observer can tell that a device restarted from a save.*

`SessionOptions::padding`, module `padding`, SPEC §29.

Every message of a padded session is framed (`type || content || 0x80 ||
00…`) and padded before encryption. The default policy,
`Padding::Padme { min_len: 256 }`, makes every message with up to 254
bytes of content the same size, and rounds larger ones with Padmé, which
costs at most about 12 % and leaves only a few bits of length information
(`O(log log L)`). `Padding::Block(n)` rounds to a multiple of `n` instead,
as Signal does with 160 bytes.

* Padding is decided per session by the initiator, bound into the
  handshake (flag bit 3 and the session AD), and saved with the session.
* Each side chooses its own bucket policy; the receiver never needs to know
  it.
* By default (`padding: None`) sessions with a hybrid identity on either
  side are padded, and classic-to-classic sessions are not, because a peer
  still on 0.1.0-alpha has a classic identity and would refuse padded
  messages. `Some(policy)` pads every session; `Some(Padding::Off)` none.
* `require_padding: true` makes either side refuse an unpadded session
  (`Error::NotPadded`), so a responder can insist on it. It also refuses
  the side's own `padding` if that never adds a byte (`Some(Padding::Off)`,
  `Some(Padding::Block(0 | 1))`), so that side's own messages are padded
  too.

**Still visible:** which bucket a message falls into. A 300 KB photo is
still obviously not a "hi". Large attachments should be encrypted
separately and uploaded in fixed-size chunks; only their key goes in a
message.

## 2. Sealed sender

Module `sealed`, SPEC §29.

`sealed::seal` wraps a whole wire message (header and all) together with a
32-byte id of the sender in an envelope encrypted to the recipient's
**recipient key**: a fresh X25519 key and an ML-KEM-768 encapsulation, so it
is quantum-safe against "record now, decrypt later". Recipient keys are
signed by the recipient's hybrid identity; classic identities cannot have
one. The server sees the recipient key id and the padded size, nothing
else from the bytes.

The recipient opens it with `sealed::open` and gives the content to the
named sender's session with `Session::decrypt_sealed`, or to `accept` with
`SessionOptions::expected_sender`. Both refuse a sender id that does not
match the session (`Error::SenderMismatch`), so a false claim never
decrypts.

**Envelope sizes still say something.** With the default `Padding::Padme`,
the envelope is padded only to the next Padmé bucket, so these differences
survive (measured):

* A sealed first (prekey) message is about 3.2 KB from a classic sender,
  5.1 KB from a hybrid sender and 8.6 KB with an initiator signature: the
  size reveals the sender's identity type and whether they signed.
  Whether a one-time prekey was used is hidden **in default padded
  sessions** (both padding layers round to at least 16 bytes); with
  `Padding::Off` or a small block size the 4-byte difference can show for some
  message lengths (measured: 60 of 2,000 lengths with `Padme` under
  `Padding::Off`, 9 with `Block(1024)`).
* With the Triple Ratchet, the same short message seals to 1,514 or 1,546
  bytes depending on whether it carries an ML-KEM chunk.
* The 256-byte Padmé floor never matters for envelopes: the smallest
  sealed content (sender id plus a padded session message) is 352 bytes.

An app that wants envelopes to say nothing beyond "small" or "large" can
seal with `Padding::Block(n)` for a large `n` (for example 1,024 for
ordinary messages and 10,240 so every prekey message lands in one class),
at a matching cost in bandwidth.

**Costs.** An envelope adds 1,180 bytes before padding (an ML-KEM-768
ciphertext is 1,088 of them). A short padded message grows from 318 to
1,498 bytes; a v2 prekey message from 3,916 to 5,114 bytes.

**Still visible, and what the app and server must do:**

* **The connection.** If the client sends the envelope over a connection
  logged in as Alice, the server knows Alice sent it. Sealed sender only
  helps if the app sends envelopes over an unauthenticated connection, as
  Signal does.
* **Abuse control.** The server can no longer see who sends what, so it
  cannot rate-limit or block by sender. Signal answers this with delivery
  tokens (a recipient lets only people who know a token derived from their
  profile key send sealed messages to them) and server-issued sender
  certificates. Both are server and app features; pqratchet does not
  provide them. Without them, sealed sender makes spam easier.
* **The recipient.** The key id names the recipient (or one of their keys),
  so the server still knows who receives what, and when.
* **Replies and timing.** If Bob answers right after an envelope arrives,
  the server can match the two up. Correlation by timing is not something a
  library can stop.
* **Key rotation.** Whoever later steals a recipient key and recorded the
  envelopes learns who sent them (never what they said). Rotate recipient
  keys, for example weekly, and delete old ones once envelopes in flight
  have arrived. The library enforces the signed expiry everywhere:
  `verify` refuses expired keys and keys valid for more than 90 days,
  `seal` refuses a cached key after `not_after`, and `open` refuses
  envelopes 30 days after it (`sealed::OPEN_GRACE`).

## 3. Cover traffic hooks

`Session::encrypt_cover`, `sealed::seal_cover`, SPEC §29.3.

A cover message has the same kind, size and ratchet behaviour as a real
message of the length you choose; the receiver's `decrypt_received` reports
`Received::Cover` and `decrypt` returns an empty plaintext. A cover
envelope needs no session at all, and `sealed::open` reports
`Opened::Cover`.

The library deliberately decides nothing about **when** to send them, to
whom, or how long to make them. That is the app's timing policy. Some
choices, from cheapest to strongest:

* Send a few cover messages at random times, so a burst of real traffic is
  less distinctive. Cheap, weak.
* Send at a constant rate (for example one message every N seconds while
  the app is open), replacing a cover message with a real one when there is
  something to send. Hides when people type, at a fixed bandwidth cost.
* Poisson-distributed sending (as in the Loopix mixnet design) with cover
  messages to random contacts. Stronger, more traffic and battery.

Draw cover lengths from the same distribution as real messages, or the
size buckets will tell them apart. Without sealed sender, session cover
messages hide only *when* and *how much* a known pair talks, not that they
talk; cover envelopes to random recipients need sealed sender to mean
anything. Neither helps against someone who can watch the devices
themselves.

`examples/cover_traffic.rs` shows a constant-rate sender.

## What is not addressed at all

* IP addresses and the network: use Tor, a proxy or a mixnet.
* Contact discovery, group membership, push notification metadata.
* Message timing correlation by the server.
* Anything on a compromised device.

These are tracked as non-goals of the library; an app that needs them has
to build them around it.
