/* Two people chat through the C API. Run with bindings/c/run-test.sh.
 * Experimental, unaudited: do not use to protect real people yet. */
#include <stdio.h>
#include <string.h>
#include "pqratchet.h"

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)
#define OK(call) do { uint32_t rc_ = (call); if (rc_ != PQ_OK) { fprintf(stderr, "FAIL %s:%d: %s -> %u (%s)\n", __FILE__, __LINE__, #call, rc_, pq_error_message(rc_)); return 1; } } while (0)

static int bytes_eq(const PqBytes *b, const char *s) {
    return b->len == strlen(s) && memcmp(b->ptr, s, b->len) == 0;
}

int main(void) {
    CHECK(pq_api_version() == 1);

    uint8_t key[PQ_STORAGE_KEY_LEN];
    OK(pq_generate_storage_key(key, sizeof key));
    uint8_t short_key[PQ_STORAGE_KEY_LEN - 1];
    CHECK(pq_generate_storage_key(short_key, sizeof short_key) == PQ_ERROR_INVALID_LENGTH);

    PqIdentity *alice = NULL, *bob = NULL;
    OK(pq_identity_generate(&alice));
    OK(pq_identity_generate(&bob));
    bool hybrid = false;
    OK(pq_identity_is_hybrid(alice, &hybrid));
    CHECK(hybrid);

    /* Bob makes prekeys and an upload for the server. */
    PqPreKeyStore *prekeys = NULL;
    PqUpload *upload = NULL;
    OK(pq_prekeys_new(bob, 3, &prekeys));
    OK(pq_prekeys_upload(prekeys, bob, &upload));
    CHECK(pq_upload_bundle_count(upload) == 3);
    const uint8_t *bundle; size_t bundle_len;
    OK(pq_upload_bundle(upload, 0, &bundle, &bundle_len));
    uint32_t kind = 0;
    OK(pq_message_kind(bundle, bundle_len, &kind));
    CHECK(kind == PQ_MESSAGE_KIND_PRE_KEY_BUNDLE);
    printf("bundle: %zu bytes\n", bundle_len);

    /* Alice starts a session; Bob accepts it. */
    PqSession *a = NULL, *b = NULL;
    PqBytes msg = {0}, pt = {0};
    bool cover = true;
    const char *hello = "hi Bob";
    OK(pq_session_initiate(alice, bundle, bundle_len, (const uint8_t *)hello, strlen(hello), NULL, &a, &msg));
    OK(pq_message_kind(msg.ptr, msg.len, &kind));
    CHECK(kind == PQ_MESSAGE_KIND_PRE_KEY_MESSAGE);
    /* The replay-cache id: 32 bytes, stable, refused for non-prekey input. */
    uint8_t id1[PQ_HANDSHAKE_ID_LEN], id2[PQ_HANDSHAKE_ID_LEN], tiny[PQ_HANDSHAKE_ID_LEN - 1];
    OK(pq_handshake_id(msg.ptr, msg.len, id1, sizeof id1));
    OK(pq_handshake_id(msg.ptr, msg.len, id2, sizeof id2));
    CHECK(memcmp(id1, id2, sizeof id1) == 0);
    CHECK(pq_handshake_id(msg.ptr, msg.len, tiny, sizeof tiny) == PQ_ERROR_INVALID_LENGTH);
    CHECK(pq_handshake_id(bundle, bundle_len, id2, sizeof id2) != PQ_OK);
    OK(pq_session_accept(bob, prekeys, msg.ptr, msg.len, NULL, &b, &pt, &cover));
    CHECK(!cover && bytes_eq(&pt, hello));
    pq_bytes_free(&pt);
    CHECK(pt.ptr == NULL && pt.len == 0);

    /* The same prekey message cannot start a second session. */
    PqSession *dup = NULL;
    CHECK(pq_session_accept(bob, prekeys, msg.ptr, msg.len, NULL, &dup, &pt, &cover) == PQ_ERROR_UNKNOWN_PRE_KEY);
    CHECK(dup == NULL && pt.ptr == NULL);
    pq_bytes_free(&msg);

    uint32_t left = 0;
    OK(pq_prekeys_remaining(prekeys, &left));
    CHECK(left == 2);

    char sa[PQ_SAFETY_NUMBER_LEN + 1], sb[PQ_SAFETY_NUMBER_LEN + 1];
    OK(pq_session_safety_number(a, sa, sizeof sa));
    OK(pq_session_safety_number(b, sb, sizeof sb));
    char too_small[PQ_SAFETY_NUMBER_LEN];
    CHECK(pq_session_safety_number(a, too_small, sizeof too_small) == PQ_ERROR_INVALID_LENGTH);
    bool flag = true;
    uint8_t version = 0;
    OK(pq_session_initiator_signed(b, &flag));
    CHECK(!flag);
    OK(pq_session_can_send(b, &flag));
    CHECK(flag);
    OK(pq_session_protocol_version(a, &version));
    CHECK(version == 2);
    CHECK(strlen(sa) == PQ_SAFETY_NUMBER_LEN && strcmp(sa, sb) == 0);
    printf("safety number: %s\n", sa);

    /* Reply, replay, forgery. */
    const char *reply = "hi Alice";
    OK(pq_session_encrypt(b, (const uint8_t *)reply, strlen(reply), &msg));
    OK(pq_session_decrypt(a, msg.ptr, msg.len, &pt, &cover));
    CHECK(bytes_eq(&pt, reply));
    /* A filled PqBytes is refused as an output rather than leaked. */
    PqBytes filled = pt;
    CHECK(pq_session_encrypt(a, (const uint8_t *)"y", 1, &pt) == PQ_ERROR_INVALID_ARGUMENT);
    CHECK(pt.ptr == filled.ptr && pt.len == filled.len);
    pq_bytes_free(&pt);
    CHECK(pq_session_decrypt(a, msg.ptr, msg.len, &pt, &cover) == PQ_ERROR_DUPLICATE_MESSAGE);
    pq_bytes_free(&msg);
    OK(pq_session_encrypt(a, (const uint8_t *)"x", 1, &msg));
    msg.ptr[msg.len - 1] ^= 1;
    CHECK(pq_session_decrypt(b, msg.ptr, msg.len, &pt, &cover) == PQ_ERROR_DECRYPT);
    pq_bytes_free(&msg);

    /* Save and restore a session and an identity. */
    PqBytes blob = {0}, old_blob = {0};
    uint8_t marker[PQ_SAVE_MARKER_LEN];
    OK(pq_session_export(a, key, sizeof key, &old_blob));
    OK(pq_session_encrypt(a, (const uint8_t *)"z", 1, &msg));
    OK(pq_session_decrypt(b, msg.ptr, msg.len, &pt, &cover));
    pq_bytes_free(&msg);
    pq_bytes_free(&pt);
    CHECK(pq_session_export_with_marker(a, key, sizeof key, &blob, marker, sizeof marker - 1) == PQ_ERROR_INVALID_LENGTH);
    CHECK(blob.ptr == NULL);
    OK(pq_session_export_with_marker(a, key, sizeof key, &blob, marker, sizeof marker));
    uint8_t marker2[PQ_SAVE_MARKER_LEN];
    OK(pq_session_save_marker(a, marker2, sizeof marker2));
    CHECK(memcmp(marker, marker2, sizeof marker) == 0);
    CHECK(pq_session_save_marker(a, marker, sizeof marker - 1) == PQ_ERROR_INVALID_LENGTH);
    PqSession *a2 = NULL;
    OK(pq_session_import(key, sizeof key, blob.ptr, blob.len, marker, sizeof marker, &a2));
    /* An older blob would reuse message keys: refused. */
    CHECK(pq_session_import(key, sizeof key, old_blob.ptr, old_blob.len, marker, sizeof marker, &dup) == PQ_ERROR_STALE_STATE);
    CHECK(dup == NULL);
    CHECK(pq_session_import(key, sizeof key, blob.ptr, blob.len, marker, 5, &dup) == PQ_ERROR_INVALID_ARGUMENT);
    CHECK(pq_session_import(key, 31, blob.ptr, blob.len, NULL, 0, &dup) == PQ_ERROR_INVALID_STORAGE_KEY);
    pq_bytes_free(&blob);
    pq_bytes_free(&old_blob);

    OK(pq_prekeys_export_with_marker(prekeys, key, sizeof key, &blob, marker, sizeof marker));
    PqPreKeyStore *prekeys2 = NULL;
    OK(pq_prekeys_import(key, sizeof key, blob.ptr, blob.len, marker, sizeof marker, &prekeys2));
    pq_bytes_free(&blob);
    OK(pq_prekeys_remaining(prekeys2, &left));
    CHECK(left == 2);
    pq_prekeys_free(prekeys2);
    OK(pq_session_encrypt(a2, (const uint8_t *)"restored", 8, &msg));
    OK(pq_session_decrypt(b, msg.ptr, msg.len, &pt, &cover));
    CHECK(bytes_eq(&pt, "restored"));
    pq_bytes_free(&pt);
    pq_bytes_free(&msg);

    OK(pq_identity_export(bob, key, sizeof key, &blob));
    PqIdentity *bob2 = NULL;
    OK(pq_identity_import(key, sizeof key, blob.ptr, blob.len, &bob2));
    pq_bytes_free(&blob);
    PqBytes pk1 = {0}, pk2 = {0}, remote = {0};
    OK(pq_identity_public_key(bob, &pk1));
    OK(pq_identity_public_key(bob2, &pk2));
    OK(pq_session_remote_identity(a, &remote));
    CHECK(pk1.len == pk2.len && memcmp(pk1.ptr, pk2.ptr, pk1.len) == 0);
    CHECK(remote.len == pk1.len && memcmp(remote.ptr, pk1.ptr, pk1.len) == 0);

    /* Post-quantum ratchet with a pinned, signed handshake. */
    PqSessionOptions opts = { true, true, false, pk1.ptr, pk1.len, true };
    PqSessionOptions strict = { false, false, true, NULL, 0, true };
    PqSession *pa = NULL, *pb = NULL;
    OK(pq_upload_bundle(upload, 1, &bundle, &bundle_len));
    OK(pq_session_initiate(alice, bundle, bundle_len, (const uint8_t *)"pq", 2, &opts, &pa, &msg));
    OK(pq_session_accept(bob, prekeys, msg.ptr, msg.len, &strict, &pb, &pt, &cover));
    pq_bytes_free(&msg);
    pq_bytes_free(&pt);
    bool pq = false;
    OK(pq_session_has_post_quantum_ratchet(pb, &pq));
    CHECK(pq);
    for (int i = 0; i < 10; i++) {
        OK(pq_session_encrypt(i % 2 ? pa : pb, (const uint8_t *)"ping", 4, &msg));
        OK(pq_session_decrypt(i % 2 ? pb : pa, msg.ptr, msg.len, &pt, &cover));
        CHECK(bytes_eq(&pt, "ping"));
        pq_bytes_free(&msg);
        pq_bytes_free(&pt);
    }

    /* Cover messages look like real ones but are reported as cover. */
    bool padded = false;
    OK(pq_session_is_padded(pa, &padded));
    CHECK(padded);
    OK(pq_session_encrypt_cover(pa, 4, &msg));
    OK(pq_session_decrypt(pb, msg.ptr, msg.len, &pt, &cover));
    CHECK(cover && pt.ptr == NULL);
    pq_bytes_free(&msg);
    OK(pq_session_encrypt(pa, (const uint8_t *)"real", 4, &msg));
    OK(pq_session_decrypt(pb, msg.ptr, msg.len, &pt, &cover));
    CHECK(!cover && bytes_eq(&pt, "real"));
    pq_bytes_free(&msg);
    pq_bytes_free(&pt);

    /* A pin on the wrong identity is refused. */
    PqBytes apk = {0};
    OK(pq_identity_public_key(alice, &apk));
    PqSessionOptions wrong = { false, false, false, apk.ptr, apk.len, false };
    OK(pq_upload_last_resort(upload, &bundle, &bundle_len));
    CHECK(pq_session_initiate(alice, bundle, bundle_len, (const uint8_t *)"x", 1, &wrong, &dup, &msg) == PQ_ERROR_IDENTITY_CHANGED);

    /* NULL handling. */
    CHECK(pq_session_encrypt(NULL, (const uint8_t *)"x", 1, &msg) == PQ_ERROR_INVALID_ARGUMENT);
    CHECK(pq_session_encrypt(a, NULL, 5, &msg) == PQ_ERROR_INVALID_ARGUMENT);
    CHECK(pq_message_kind(NULL, 0, &kind) == PQ_ERROR_MALFORMED);
    pq_bytes_free(NULL);
    pq_session_free(NULL);

    pq_bytes_free(&apk); pq_bytes_free(&pk1); pq_bytes_free(&pk2); pq_bytes_free(&remote);
    pq_session_free(a); pq_session_free(a2); pq_session_free(b); pq_session_free(pa); pq_session_free(pb);
    pq_upload_free(upload);
    pq_prekeys_free(prekeys);
    pq_identity_free(alice); pq_identity_free(bob); pq_identity_free(bob2);

    if (failures) { fprintf(stderr, "%d check(s) failed\n", failures); return 1; }
    printf("C bindings: all checks passed\n");
    return 0;
}
