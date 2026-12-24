// Two people chat through the Kotlin bindings. Run with kotlin/run.sh.
// Experimental, unaudited: do not use to protect real people yet.
import dev.cryptarch.*

/** The text of a real message; decrypt returns null for a cover message. */
fun text(b: ByteArray?): String = String(b ?: error("expected a real message, got cover"))

fun check(cond: Boolean, what: String) {
    if (!cond) throw IllegalStateException("check failed: $what")
}

fun main() {
    check(apiVersion() == 1u, "api version")

    // Each person creates an identity once and saves it encrypted.
    val storageKey = generateStorageKey()
    val alice = Identity.generate()
    val bob = Identity.generate()
    check(alice.isHybrid(), "hybrid identity")

    // Bob creates prekeys and gives the upload to the server.
    val bobPrekeys = PreKeyStore(bob, 5u)
    val upload = bobPrekeys.upload(bob)
    println("Bob uploads ${upload.bundles.size} one-time bundles of ${upload.bundles[0].size} bytes")

    // Alice fetches one bundle and starts a session.
    val started = initiateSession(alice, upload.bundles[0], "hi Bob".toByteArray(), SessionOptions())
    check(messageKind(started.message) == MessageKind.PRE_KEY_MESSAGE, "prekey message")
    check(handshakeId(started.message).size == 32, "handshake id")

    // Bob accepts it, then saves his prekeys (a one-time key was used).
    val accepted = acceptSession(bob, bobPrekeys, started.message, SessionOptions())
    check(text(accepted.plaintext) == "hi Bob", "first message")
    val saved = bobPrekeys.exportWithMarker(storageKey) // blob and marker from one lock
    val savedPrekeys = saved.blob
    val savedPrekeysMarker = saved.saveMarker

    val a = started.session
    val b = accepted.session
    check(a.safetyNumber() == b.safetyNumber(), "safety numbers match")
    println("Safety number: ${a.safetyNumber()}")

    val reply = b.encrypt("hi Alice".toByteArray())
    check(text(a.decrypt(reply)) == "hi Alice", "reply")

    // Replays and forgeries throw typed exceptions.
    try { a.decrypt(reply); check(false, "replay refused") } catch (e: PqException.DuplicateMessage) {}
    val forged = a.encrypt("x".toByteArray()); forged[forged.size - 1] = (forged[forged.size - 1].toInt() xor 1).toByte()
    try { b.decrypt(forged); check(false, "forgery refused") } catch (e: PqException.Decrypt) {}

    // Save, "restart", restore.
    // Keep saveMarker() somewhere backups can't roll back: an older blob, or
    // one of an earlier session with this contact, is refused.
    val oldBlob = a.exportEncrypted(storageKey)
    b.decrypt(a.encrypt("one more".toByteArray()))
    val newest = a.saveMarker()
    val restored = Session.importEncrypted(storageKey, a.exportEncrypted(storageKey), newest)
    check(text(b.decrypt(restored.encrypt("after restart".toByteArray()))) == "after restart", "restore")
    try { Session.importEncrypted(storageKey, oldBlob, newest); check(false, "stale refused") } catch (e: PqException.StaleState) {}
    check(PreKeyStore.importEncrypted(storageKey, savedPrekeys, savedPrekeysMarker).oneTimePrekeysRemaining() == 4u, "prekeys restored")

    // Post-quantum ratchet, a signed handshake and a pinned identity.
    val opts = SessionOptions(postQuantumRatchet = true, signInitiator = true, pinnedPeer = bob.publicKey())
    val pq = initiateSession(alice, upload.bundles[1], "pq".toByteArray(), opts)
    val pqBob = acceptSession(bob, bobPrekeys, pq.message, SessionOptions(requireInitiatorSignature = true))
    check(pqBob.session.hasPostQuantumRatchet() && pqBob.session.initiatorSigned(), "pq session")
    for (i in 0 until 10) {
        check(text(pq.session.decrypt(pqBob.session.encrypt("m$i".toByteArray()))) == "m$i", "pq message $i")
    }
    // A new session with Bob: its marker refuses the earlier session's backup.
    val again = initiateSession(alice, upload.bundles[3], "again".toByteArray(), SessionOptions())
    try { Session.importEncrypted(storageKey, oldBlob, again.session.saveMarker()); check(false, "old session refused") } catch (e: PqException.StaleState) {}

    // Cover messages: decrypt returns null (show nothing).
    check(pq.session.isPadded(), "padded")
    check(pqBob.session.decrypt(pq.session.encryptCover(8u)) == null, "cover is null")

    try {
        initiateSession(alice, upload.bundles[2], "x".toByteArray(), SessionOptions(pinnedPeer = alice.publicKey()))
        check(false, "pin enforced")
    } catch (e: PqException.IdentityChanged) {}

    listOf(alice, bob, bobPrekeys, a, b, restored, pq.session, pqBob.session, again.session).forEach { it.close() }
    println("Kotlin bindings: all checks passed")
}
