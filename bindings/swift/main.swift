// Two people chat through the Swift bindings. Run with swift/run.sh.
// Experimental, unaudited: do not use to protect real people yet.
import Foundation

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
    let accepted = try acceptSession(identity: bob, prekeys: bobPrekeys, message: started.message,
                                     options: SessionOptions())
    check(String(decoding: accepted.plaintext, as: UTF8.self) == "hi Bob", "first message")
    let savedPrekeys = try bobPrekeys.exportEncrypted(storageKey: storageKey)

    let a = started.session, b = accepted.session
    check(try a.safetyNumber() == b.safetyNumber(), "safety numbers match")
    print("Safety number: \(try a.safetyNumber())")

    let reply = try b.encrypt(plaintext: Data("hi Alice".utf8))
    check(String(decoding: try a.decrypt(message: reply), as: UTF8.self) == "hi Alice", "reply")
    expect(.DuplicateMessage, "replay") { _ = try a.decrypt(message: reply) }
    var forged = try a.encrypt(plaintext: Data("x".utf8))
    forged[forged.count - 1] ^= 1
    expect(.Decrypt, "forgery") { _ = try b.decrypt(message: forged) }

    // Save, "restart", restore.
    // Keep generation() somewhere backups can't roll back: an older blob is refused.
    let oldBlob = try a.exportEncrypted(storageKey: storageKey)
    _ = try b.decrypt(message: try a.encrypt(plaintext: Data("one more".utf8)))
    let newest = try a.generation()
    let restored = try Session.importEncrypted(storageKey: storageKey,
                                               blob: try a.exportEncrypted(storageKey: storageKey),
                                               minGeneration: newest)
    let m = try restored.encrypt(plaintext: Data("after restart".utf8))
    check(String(decoding: try b.decrypt(message: m), as: UTF8.self) == "after restart", "restore")
    expect(.StaleState, "stale blob") {
        _ = try Session.importEncrypted(storageKey: storageKey, blob: oldBlob, minGeneration: newest)
    }
    check(try PreKeyStore.importEncrypted(storageKey: storageKey, blob: savedPrekeys, minGeneration: 0)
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
        check(String(decoding: try pq.session.decrypt(message: c), as: UTF8.self) == "m\(i)", "pq message")
    }
    expect(.IdentityChanged, "pin") {
        _ = try initiateSession(identity: alice, bundle: upload.bundles[2], firstMessage: Data("x".utf8),
                                options: SessionOptions(pinnedPeer: alice.publicKey()))
    }
    print("Swift bindings: all checks passed")
}

do { try run() } catch { fatalError("unexpected error: \(error)") }
