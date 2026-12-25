// Runs on an Android emulator or device: the same checks as bindings/kotlin/Example.kt, but against the
// native library as it ships in the AAR (loaded through JNA from the app's native library folder).
// Experimental, unaudited: do not use to protect real people yet.
package dev.cryptarch

import android.os.Build
import android.system.Os
import android.system.OsConstants
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class CryptarchInstrumentedTest {

    /** The text of a real message; decrypt returns null for a cover message. */
    private fun text(b: ByteArray?): String = String(b ?: error("expected a real message, got cover"))

    /** Two people with a started session (a Chat): Bob's prekeys, Alice's session, Bob's session. */
    private class Chat(
        val alice: Identity,
        val bob: Identity,
        val bobPrekeys: PreKeyStore,
        val upload: PreKeyUpload,
        val a: Session,
        val b: Session,
    ) {
        fun close() = listOf(alice, bob, bobPrekeys, a, b).forEach { it.close() }
    }

    private fun startPair(): Chat {
        val alice = Identity.generate()
        val bob = Identity.generate()
        val bobPrekeys = PreKeyStore(bob, 5u)
        val upload = bobPrekeys.upload(bob)
        val started = initiateSession(alice, upload.bundles[0], "hi Bob".toByteArray(), SessionOptions())
        val accepted = acceptSession(bob, bobPrekeys, started.message, SessionOptions())
        assertEquals("hi Bob", text(accepted.plaintext))
        return Chat(alice, bob, bobPrekeys, upload, started.session, accepted.session)
    }

    @Test
    fun nativeLibraryLoadsAndReportsTheDevice() {
        // Printed so a log shows which ABI and page size the library really ran on (16 KB images
        // report 16384; the 64-bit libraries are built to load on them).
        val pageSize = Os.sysconf(OsConstants._SC_PAGESIZE)
        println("cryptarch test device: abis=${Build.SUPPORTED_ABIS.toList()} sdk=${Build.VERSION.SDK_INT} pageSize=$pageSize")
        assertTrue(pageSize >= 4096)
        // CI passes -Pandroid.testInstrumentationRunnerArguments.expectedPageSize=... so a 16 KB image
        // that quietly ran with 4 KB pages (or the reverse) fails here instead of passing for nothing.
        InstrumentationRegistry.getArguments().getString("expectedPageSize")?.let {
            assertEquals("memory page size of the device", it.toLong(), pageSize)
        }
        assertEquals(1u, apiVersion())
    }

    @Test
    fun handshakeAndConversation() {
        val p = startPair()
        try {
            assertTrue(p.alice.isHybrid())
            assertEquals(5, p.upload.bundles.size)
            assertEquals(p.a.safetyNumber(), p.b.safetyNumber())
            val reply = p.b.encrypt("hi Alice".toByteArray())
            assertEquals("hi Alice", text(p.a.decrypt(reply)))
            for (i in 0 until 20) {
                assertEquals("a$i", text(p.b.decrypt(p.a.encrypt("a$i".toByteArray()))))
                assertEquals("b$i", text(p.a.decrypt(p.b.encrypt("b$i".toByteArray()))))
            }
        } finally {
            p.close()
        }
    }

    @Test
    fun handshakeMessageHasTheRightKind() {
        val alice = Identity.generate()
        val bob = Identity.generate()
        val bobPrekeys = PreKeyStore(bob, 2u)
        val upload = bobPrekeys.upload(bob)
        val started = initiateSession(alice, upload.bundles[0], "hello".toByteArray(), SessionOptions())
        assertEquals(MessageKind.PRE_KEY_MESSAGE, messageKind(started.message))
        assertEquals(32, handshakeId(started.message).size)
        listOf(alice, bob, bobPrekeys, started.session).forEach { it.close() }
    }

    @Test
    fun replaysAndForgeriesAreRefusedWithTypedErrors() {
        val p = startPair()
        try {
            val reply = p.b.encrypt("hi Alice".toByteArray())
            assertEquals("hi Alice", text(p.a.decrypt(reply)))
            assertThrows(PqException.DuplicateMessage::class.java) { p.a.decrypt(reply) }

            val forged = p.a.encrypt("x".toByteArray())
            forged[forged.size - 1] = (forged[forged.size - 1].toInt() xor 1).toByte()
            assertThrows(PqException.Decrypt::class.java) { p.b.decrypt(forged) }
        } finally {
            p.close()
        }
    }

    @Test
    fun savedStateRestoresAndRollbackIsRefused() {
        val p = startPair()
        try {
            val storageKey = generateStorageKey()
            val oldBlob = p.a.exportEncrypted(storageKey)
            assertEquals("one more", text(p.b.decrypt(p.a.encrypt("one more".toByteArray()))))
            val newest = p.a.saveMarker()

            val restored = Session.importEncrypted(storageKey, p.a.exportEncrypted(storageKey), newest)
            assertEquals("after restart", text(p.b.decrypt(restored.encrypt("after restart".toByteArray()))))
            restored.close()

            // An older blob than the marker is refused.
            assertThrows(PqException.StaleState::class.java) { Session.importEncrypted(storageKey, oldBlob, newest) }

            // A wrong key is refused too.
            assertThrows(PqException::class.java) { Session.importEncrypted(generateStorageKey(), p.a.exportEncrypted(storageKey), newest) }

            // Prekeys: one one-time key was used by the handshake.
            val saved = p.bobPrekeys.exportWithMarker(storageKey)
            val prekeys = PreKeyStore.importEncrypted(storageKey, saved.blob, saved.saveMarker)
            assertEquals(4u, prekeys.oneTimePrekeysRemaining())
            prekeys.close()
        } finally {
            p.close()
        }
    }

    @Test
    fun postQuantumRatchetSignedHandshakeAndPinnedIdentity() {
        val p = startPair()
        try {
            val opts = SessionOptions(postQuantumRatchet = true, signInitiator = true, pinnedPeer = p.bob.publicKey())
            val pq = initiateSession(p.alice, p.upload.bundles[1], "pq".toByteArray(), opts)
            val pqBob = acceptSession(p.bob, p.bobPrekeys, pq.message, SessionOptions(requireInitiatorSignature = true))
            assertTrue(pqBob.session.hasPostQuantumRatchet())
            assertTrue(pqBob.session.initiatorSigned())
            for (i in 0 until 10) {
                assertEquals("m$i", text(pq.session.decrypt(pqBob.session.encrypt("m$i".toByteArray()))))
            }
            pq.session.close()
            pqBob.session.close()

            // A bundle that does not belong to the pinned identity is refused.
            assertThrows(PqException.IdentityChanged::class.java) {
                initiateSession(
                    p.alice, p.upload.bundles[2], "x".toByteArray(),
                    SessionOptions(pinnedPeer = p.alice.publicKey()),
                )
            }
        } finally {
            p.close()
        }
    }

    @Test
    fun paddingAndCoverMessages() {
        val p = startPair()
        try {
            val opts = SessionOptions(postQuantumRatchet = true)
            val pq = initiateSession(p.alice, p.upload.bundles[1], "pq".toByteArray(), opts)
            val pqBob = acceptSession(p.bob, p.bobPrekeys, pq.message, SessionOptions())
            assertTrue(pq.session.isPadded())
            // A cover message decrypts to null: show nothing.
            assertNull(pqBob.session.decrypt(pq.session.encryptCover(8u)))
            // A real message after a cover message still arrives.
            val real = pq.session.encrypt("real".toByteArray())
            assertNotNull(pqBob.session.decrypt(real))
            pq.session.close()
            pqBob.session.close()
        } finally {
            p.close()
        }
    }

    @Test
    fun largeMessageRoundTrips() {
        val p = startPair()
        try {
            val big = ByteArray(256 * 1024) { (it * 31).toByte() }
            assertArrayEquals(big, p.b.decrypt(p.a.encrypt(big)))
        } finally {
            p.close()
        }
    }
}
