/* Part 1: argument handling: NULLs, exact-size buffers, output-untouched-on-error, wrong lengths. */
#include "common.h"

static const uint8_t SENT = 0xAA;

int main(void) {
  printf("== A1: NULL / zero-length / exact-size buffer sweep\n");
  World w = world_new();
  Pair p = pair_new(&w, 0, NULL);

  /* storage key buffer: exactly 32 (heap, so ASan sees overflow), 31, NULL */
  uint8_t *k = malloc(32);
  CHECK(pq_generate_storage_key(k, 32) == PQ_OK, "exact 32");
  CHECK(pq_generate_storage_key(k, 31) == PQ_ERROR_INVALID_LENGTH, "31 must be refused");
  CHECK(pq_generate_storage_key(NULL, 32) == PQ_ERROR_INVALID_ARGUMENT, "NULL buf");
  CHECK(pq_generate_storage_key(NULL, 0) == PQ_ERROR_INVALID_ARGUMENT, "NULL buf len 0");
  free(k);

  /* safety number: exactly 61 ok, 60 refused, terminator written, nothing after */
  char *sn = malloc(61); memset(sn, 'x', 61);
  CHECK(pq_session_safety_number(p.a, sn, 61) == PQ_OK, "61");
  CHECK(sn[60] == 0 && strlen(sn) == 60, "NUL at 60, 60 digits");
  char *sn2 = malloc(60);
  CHECK(pq_session_safety_number(p.a, sn2, 60) == PQ_ERROR_INVALID_LENGTH, "60 refused");
  CHECK(pq_session_safety_number(p.a, NULL, 61) == PQ_ERROR_INVALID_ARGUMENT, "NULL");
  free(sn); free(sn2);

  /* save markers: exactly 24, 23, NULL, via every entry point */
  uint8_t *m = malloc(24);
  CHECK(pq_session_save_marker(p.a, m, 24) == PQ_OK, "marker 24");
  CHECK(pq_session_save_marker(p.a, m, 23) == PQ_ERROR_INVALID_LENGTH, "marker 23");
  CHECK(pq_session_save_marker(p.a, NULL, 24) == PQ_ERROR_INVALID_ARGUMENT, "marker NULL");
  CHECK(pq_prekeys_save_marker(w.bob_store, m, 24) == PQ_OK, "prekeys marker 24");
  CHECK(pq_prekeys_save_marker(w.bob_store, m, 23) == PQ_ERROR_INVALID_LENGTH, "prekeys marker 23");
  PqBytes blob = {0};
  CHECK(pq_session_export_with_marker(p.a, w.key, 32, &blob, m, 23) == PQ_ERROR_INVALID_LENGTH, "export_with_marker 23");
  CHECK(blob.ptr == NULL && blob.len == 0, "nothing written on error");
  CHECK(pq_session_export_with_marker(p.a, w.key, 32, &blob, m, 24) == PQ_OK, "export_with_marker 24");
  pq_bytes_free(&blob);
  free(m);

  /* NULL handles everywhere */
  PqBytes o = {0}; bool f = true; uint32_t u = 0; uint8_t v = 0;
  CHECK(pq_session_encrypt(NULL, (const uint8_t *)"x", 1, &o) == PQ_ERROR_INVALID_ARGUMENT, "encrypt NULL session");
  CHECK(pq_session_decrypt(NULL, (const uint8_t *)"x", 1, &o, &f) == PQ_ERROR_INVALID_ARGUMENT, "decrypt NULL session");
  CHECK(pq_session_is_padded(NULL, &f) == PQ_ERROR_INVALID_ARGUMENT, "is_padded NULL");
  CHECK(pq_session_protocol_version(NULL, &v) == PQ_ERROR_INVALID_ARGUMENT, "version NULL");
  CHECK(pq_session_remote_identity(NULL, &o) == PQ_ERROR_INVALID_ARGUMENT, "remote_identity NULL");
  CHECK(pq_identity_export(NULL, w.key, 32, &o) == PQ_ERROR_INVALID_ARGUMENT, "id export NULL");
  CHECK(pq_identity_public_key(NULL, &o) == PQ_ERROR_INVALID_ARGUMENT, "id pub NULL");
  CHECK(pq_identity_is_hybrid(NULL, &f) == PQ_ERROR_INVALID_ARGUMENT, "is_hybrid NULL");
  CHECK(pq_prekeys_new(NULL, 1, NULL) == PQ_ERROR_INVALID_ARGUMENT, "prekeys_new NULLs");
  CHECK(pq_prekeys_remaining(NULL, &u) == PQ_ERROR_INVALID_ARGUMENT, "remaining NULL");
  CHECK(pq_prekeys_upload(NULL, NULL, NULL) == PQ_ERROR_INVALID_ARGUMENT, "upload NULLs");
  CHECK(pq_upload_bundle_count(NULL) == 0, "bundle_count NULL");
  const uint8_t *bp; size_t bl;
  CHECK(pq_upload_bundle(NULL, 0, &bp, &bl) == PQ_ERROR_INVALID_ARGUMENT, "upload_bundle NULL");
  CHECK(pq_upload_bundle(w.upload, SIZE_MAX, &bp, &bl) == PQ_ERROR_INVALID_ARGUMENT, "bundle index SIZE_MAX");
  CHECK(pq_upload_bundle(w.upload, 8, &bp, &bl) == PQ_ERROR_INVALID_ARGUMENT, "bundle index == count");
  CHECK(pq_upload_last_resort(NULL, &bp, &bl) == PQ_ERROR_INVALID_ARGUMENT, "last_resort NULL");
  pq_session_free(NULL); pq_identity_free(NULL); pq_prekeys_free(NULL); pq_upload_free(NULL); pq_bytes_free(NULL);
  CHECK(o.ptr == NULL && o.len == 0, "no output written by any NULL-handle call");

  /* NULL pointer with non-zero length, non-NULL with zero length */
  CHECK(pq_session_decrypt(p.b, NULL, 5, &o, &f) == PQ_ERROR_INVALID_ARGUMENT, "NULL msg, len 5");
  CHECK(pq_session_decrypt(p.b, NULL, 0, &o, &f) != PQ_OK, "empty message must not decrypt");
  CHECK(pq_session_decrypt(p.b, (const uint8_t *)"", 0, &o, &f) != PQ_OK, "empty message must not decrypt (non-NULL)");
  CHECK(pq_message_kind(NULL, 0, &u) != PQ_OK, "kind of nothing");
  CHECK(pq_message_kind((const uint8_t *)"\x02", 1, &u) != PQ_OK, "kind of 1 byte");
  CHECK(pq_message_kind(NULL, 3, &u) == PQ_ERROR_INVALID_ARGUMENT, "kind NULL len 3");
  CHECK(pq_message_kind((const uint8_t *)"\x02\x02", 2, NULL) == PQ_ERROR_INVALID_ARGUMENT, "kind NULL out");

  /* wrong key lengths: 0, 31, 33, NULL */
  for (size_t kl = 0; kl <= 40; kl += (kl == 0 ? 31 : 1)) {
    if (kl == 32) continue;
    PqBytes b2 = {0};
    uint32_t c = pq_session_export(p.a, w.key, kl, &b2);
    CHECK(c == PQ_ERROR_INVALID_STORAGE_KEY || c == PQ_ERROR_INVALID_LENGTH, "export key len %zu -> %u", kl, c);
    CHECK(b2.ptr == NULL, "nothing written on bad key len");
  }
  { PqBytes b2 = {0}; CHECK(pq_session_export(p.a, NULL, 32, &b2) == PQ_ERROR_INVALID_ARGUMENT, "NULL key"); }

  /* output PqBytes must be empty: a filled one is refused and untouched */
  PqBytes filled = {0};
  MUST_OK(pq_session_encrypt(p.a, (const uint8_t *)"abc", 3, &filled));
  uint8_t *oldp = filled.ptr; size_t oldl = filled.len;
  CHECK(pq_session_encrypt(p.a, (const uint8_t *)"abc", 3, &filled) == PQ_ERROR_INVALID_ARGUMENT, "filled out refused");
  CHECK(filled.ptr == oldp && filled.len == oldl, "filled out untouched");
  pq_bytes_free(&filled);
  CHECK(filled.ptr == NULL && filled.len == 0, "free resets");
  pq_bytes_free(&filled); /* again on the reset struct: documented safe */

  /* ptr NULL but len != 0 and ptr != NULL but len == 0 in the *output* struct */
  PqBytes odd = { NULL, 7 };
  CHECK(pq_session_encrypt(p.a, (const uint8_t *)"abc", 3, &odd) == PQ_ERROR_INVALID_ARGUMENT, "out {NULL,7} refused");
  pq_bytes_free(&odd); /* ptr NULL, len 7: must be a no-op for memory */
  NOTE("pq_bytes_free on {NULL,7} reset it to {0}: %s", (odd.ptr == NULL && odd.len == 0) ? "yes" : "NO");

  /* error codes: every u32 gives a non-NULL, NUL-terminated string */
  for (uint32_t c = 0; c < 130; c++) { const char *s = pq_error_message(c); CHECK(s && strlen(s) < 80, "msg %u", c); }
  CHECK(pq_error_message(0xFFFFFFFFu) != NULL, "msg UINT32_MAX");
  CHECK(strcmp(pq_error_message(25), "unknown error code") == 0, "code 25 unmapped: %s", pq_error_message(25));

  /* empty plaintext vs cover message must be distinguishable */
  PqBytes ct = {0}, pt = {0}; bool cover = true;
  MUST_OK(pq_session_encrypt(p.a, NULL, 0, &ct));
  MUST_OK(pq_session_decrypt(p.b, ct.ptr, ct.len, &pt, &cover));
  CHECK(!cover && pt.ptr == NULL && pt.len == 0, "empty plaintext round trips as non-cover (cover=%d)", cover);
  pq_bytes_free(&ct); pq_bytes_free(&pt);
  MUST_OK(pq_session_encrypt_cover(p.a, 100, &ct));
  cover = false; MUST_OK(pq_session_decrypt(p.b, ct.ptr, ct.len, &pt, &cover));
  CHECK(cover && pt.ptr == NULL, "cover flagged");
  pq_bytes_free(&ct);
  CHECK(pq_session_encrypt_cover(p.a, 0xFFFFFFFFu, &ct) != PQ_OK, "cover len UINT32_MAX must be refused");
  CHECK(ct.ptr == NULL, "no output for refused cover");
  NOTE("encrypt_cover(len=0) -> %u", pq_session_encrypt_cover(p.a, 0, &ct)); pq_bytes_free(&ct);

  /* counts */
  CHECK(pq_prekeys_add_one_time(w.bob_store, w.bob, 1001) == PQ_ERROR_INVALID_ARGUMENT, "add 1001 refused");
  CHECK(pq_prekeys_add_one_time(w.bob_store, w.bob, 0xFFFFFFFFu) == PQ_ERROR_INVALID_ARGUMENT, "add UINT32_MAX refused");
  { PqPreKeyStore *s2 = (PqPreKeyStore *)(uintptr_t)0x1234; CHECK(pq_prekeys_new(w.bob, 1001, &s2) == PQ_ERROR_INVALID_ARGUMENT, "new 1001"); CHECK(s2 == (PqPreKeyStore *)(uintptr_t)0x1234, "out handle untouched on error"); }
  { PqPreKeyStore *s2 = NULL; CHECK(pq_prekeys_new(w.bob, 0, &s2) == PQ_OK, "new 0 prekeys"); if (s2) { uint32_t rem = 99; pq_prekeys_remaining(s2, &rem); NOTE("store with 0 one-time prekeys: remaining=%u", rem); pq_prekeys_free(s2); } }

  /* out-handle / out-flag untouched on error */
  { PqSession *s = (PqSession *)(uintptr_t)0x5555; uint8_t pat[1] = {SENT};
    uint32_t c = pq_session_import(w.key, 32, (const uint8_t *)"junk", 4, NULL, 0, &s);
    CHECK(c != PQ_OK && s == (PqSession *)(uintptr_t)0x5555, "import junk: code %u, handle untouched", c); (void)pat; }
  { bool fl = false; memset(&fl, SENT, 1); uint8_t *raw = (uint8_t *)&fl; PqBytes pp = {0};
    uint32_t c = pq_session_decrypt(p.b, (const uint8_t *)"garbage-garbage", 15, &pp, &fl);
    CHECK(c != PQ_OK && *raw == SENT && pp.ptr == NULL, "decrypt garbage: code %u, flag untouched (0x%02x)", c, *raw); }

  /* identity blob/key swap */
  { PqIdentity *i2 = NULL; PqBytes ib = {0}; MUST_OK(pq_identity_export(w.alice, w.key, 32, &ib));
    CHECK(pq_identity_import(w.key, 32, ib.ptr, ib.len, &i2) == PQ_OK, "identity round trip"); pq_identity_free(i2);
    i2 = NULL; uint8_t k2[32]; pq_generate_storage_key(k2, 32);
    CHECK(pq_identity_import(k2, 32, ib.ptr, ib.len, &i2) != PQ_OK && i2 == NULL, "wrong key refused");
    /* a session blob given to the identity importer and vice versa */
    PqBytes sb = {0}; MUST_OK(pq_session_export(p.a, w.key, 32, &sb));
    CHECK(pq_identity_import(w.key, 32, sb.ptr, sb.len, &i2) != PQ_OK && i2 == NULL, "session blob as identity refused");
    PqSession *s2 = NULL; CHECK(pq_session_import(w.key, 32, ib.ptr, ib.len, NULL, 0, &s2) != PQ_OK && s2 == NULL, "identity blob as session refused");
    PqPreKeyStore *ps = NULL; CHECK(pq_prekeys_import(w.key, 32, sb.ptr, sb.len, NULL, 0, &ps) != PQ_OK && ps == NULL, "session blob as prekeys refused");
    pq_bytes_free(&sb); pq_bytes_free(&ib); }

  printf("A1 done: %d failures, %d notes\n", g_fail, g_note);
  return g_fail ? 1 : 0;
}
