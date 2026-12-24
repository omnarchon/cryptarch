// Two people chat through the Swift bindings. Run with swift/run.sh.
// Experimental, unaudited: do not use to protect real people yet.
import Foundation

/// The text of a real message; decrypt returns nil for a cover message.
func text(_ d: Data?) -> String {
    guard let d else { fatalError("expected a real message, got cover") }
    return String(decoding: d, as: UTF8.self)
}

func check(_ cond: Bool, _ what: String) {
    if !cond { fatalError("check failed: \(what)") }
}

func expect(_ error: PqError, _ what: String, _ body: () throws -> Void) {
    do { try body(); fatalError("expected \(error): \(what)") }
    catch let e as PqError { check(e == error, "\(what): got \(e)") }
    catch { fatalError("unexpected error \(error)") }
}

func run() throws {
    check(apiVersion() == 1, "api version")

    let storageKey = generateStorageKey()
    let alice = Identity.generate()
    let bob = Identity.generate()
    check(alice.isHybrid(), "hybrid identity")

    // Bob creates prekeys and gives the upload to the server.
    let bobPrekeys = try PreKeyStore(identity: bob, oneTimePrekeys: 5)
    let upload = try bobPrekeys.upload(identity: bob)
    print("Bob uploads \(upload.bundles.count) one-time bundles of \(upload.bundles[0].count) bytes")

    // Alice starts a session; Bob accepts it and saves his prekeys.
    let started = try initiateSession(identity: alice, bundle: upload.bundles[0],
                                      firstMessage: Data("hi Bob".utf8), options: SessionOptions())
    check(try messageKind(bytes: started.message) == .preKeyMessage, "prekey message")
    check(try handshakeId(bytes: started.message).count == 32, "handshake id")
    let accepted = try acceptSession(identity: bob, prekeys: bobPrekeys, message: started.message,
                                     options: SessionOptions())
    check(text(accepted.plaintext) == "hi Bob", "first message")
    let saved = try bobPrekeys.exportWithMarker(storageKey: storageKey) // blob and marker from one lock
    let savedPrekeys = saved.blob, savedPrekeysMarker = saved.saveMarker

    let a = started.session, b = accepted.session
    check(try a.safetyNumber() == b.safetyNumber(), "safety numbers match")
    print("Safety number: \(try a.safetyNumber())")

    let reply = try b.encrypt(plaintext: Data("hi Alice".utf8))
    check(text(try a.decrypt(message: reply)) == "hi Alice", "reply")
    expect(.DuplicateMessage, "replay") { _ = try a.decrypt(message: reply) }
    var forged = try a.encrypt(plaintext: Data("x".utf8))
    forged[forged.count - 1] ^= 1
    expect(.Decrypt, "forgery") { _ = try b.decrypt(message: forged) }

    // Save, "restart", restore.
    // Keep saveMarker() somewhere backups can't roll back: an older blob, or
    // one of an earlier session with this contact, is refused.
    let oldBlob = try a.exportEncrypted(storageKey: storageKey)
    _ = try b.decrypt(message: try a.encrypt(plaintext: Data("one more".utf8)))
    let newest = try a.saveMarker()
    let restored = try Session.importEncrypted(storageKey: storageKey,
                                               blob: try a.exportEncrypted(storageKey: storageKey),
                                               lastSaveMarker: newest)
    let m = try restored.encrypt(plaintext: Data("after restart".utf8))
    check(text(try b.decrypt(message: m)) == "after restart", "restore")
    expect(.StaleState, "stale blob") {
        _ = try Session.importEncrypted(storageKey: storageKey, blob: oldBlob, lastSaveMarker: newest)
    }
    check(try PreKeyStore.importEncrypted(storageKey: storageKey, blob: savedPrekeys, lastSaveMarker: savedPrekeysMarker)
            .oneTimePrekeysRemaining() == 4, "prekeys restored")

    // Post-quantum ratchet, a signed handshake and a pinned identity.
    let opts = SessionOptions(postQuantumRatchet: true, signInitiator: true, pinnedPeer: bob.publicKey())
    let pq = try initiateSession(identity: alice, bundle: upload.bundles[1],
                                 firstMessage: Data("pq".utf8), options: opts)
    let pqBob = try acceptSession(identity: bob, prekeys: bobPrekeys, message: pq.message,
                                  options: SessionOptions(requireInitiatorSignature: true))
    check(try pqBob.session.hasPostQuantumRatchet() && pqBob.session.initiatorSigned(), "pq session")
    for i in 0..<10 {
        let c = try pqBob.session.encrypt(plaintext: Data("m\(i)".utf8))
        check(text(try pq.session.decrypt(message: c)) == "m\(i)", "pq message")
    }
    // A new session with Bob: its marker refuses the earlier session's backup.
    let again = try initiateSession(identity: alice, bundle: upload.bundles[3],
                                    firstMessage: Data("again".utf8), options: SessionOptions())
    expect(.StaleState, "old session") {
        _ = try Session.importEncrypted(storageKey: storageKey, blob: oldBlob,
                                        lastSaveMarker: try again.session.saveMarker())
    }

    // Cover messages: decrypt returns nil (show nothing).
    check(try pq.session.isPadded(), "padded")
    check(try pqBob.session.decrypt(message: try pq.session.encryptCover(len: 8)) == nil, "cover is nil")

    expect(.IdentityChanged, "pin") {
        _ = try initiateSession(identity: alice, bundle: upload.bundles[2], firstMessage: Data("x".utf8),
                                options: SessionOptions(pinnedPeer: alice.publicKey()))
    }
    print("Swift bindings: all checks passed")
}

do { try run() } catch { fatalError("unexpected error: \(error)") }
