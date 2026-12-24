#ifndef FFI_ATTACK_COMMON_H
#define FFI_ATTACK_COMMON_H
#include "cryptarch.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0, g_note = 0;
#define CHECK(cond, ...) do { if (!(cond)) { g_fail++; printf("  FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define NOTE(...) do { g_note++; printf("  NOTE: "); printf(__VA_ARGS__); printf("\n"); } while (0)
#define MUST_OK(call) do { uint32_t _c = (call); if (_c != PQ_OK) { printf("  SETUP FAILED %s:%d: %s -> %u (%s)\n", __FILE__, __LINE__, #call, _c, pq_error_message(_c)); exit(70); } } while (0)

typedef struct {
  PqIdentity *alice, *bob;
  PqPreKeyStore *bob_store;
  PqUpload *upload;
  uint8_t key[32];
  uint8_t *bundle; size_t bundle_len;
} World;

/* An established pair: alice (initiator) <-> bob, plus the first message exchanged. */
typedef struct {
  PqSession *a, *b;
  PqBytes first;      /* alice's prekey message (owned) */
} Pair;

static World world_new(void) {
  World w; memset(&w, 0, sizeof w);
  MUST_OK(pq_identity_generate(&w.alice));
  MUST_OK(pq_identity_generate(&w.bob));
  MUST_OK(pq_prekeys_new(w.bob, 8, &w.bob_store));
  MUST_OK(pq_prekeys_upload(w.bob_store, w.bob, &w.upload));
  MUST_OK(pq_generate_storage_key(w.key, 32));
  return w;
}
static void world_bundle(World *w, int idx, uint8_t **out, size_t *len) {
  const uint8_t *p; size_t l;
  MUST_OK(pq_upload_bundle(w->upload, (size_t)idx, &p, &l));
  *out = malloc(l); memcpy(*out, p, l); *len = l;
}
static Pair pair_new(World *w, int idx, const PqSessionOptions *opt) {
  Pair p; memset(&p, 0, sizeof p);
  uint8_t *b; size_t bl; world_bundle(w, idx, &b, &bl);
  const char *hi = "hello";
  MUST_OK(pq_session_initiate(w->alice, b, bl, (const uint8_t *)hi, 5, opt, &p.a, &p.first));
  PqBytes pt = {0}; bool cover = true;
  MUST_OK(pq_session_accept(w->bob, w->bob_store, p.first.ptr, p.first.len, NULL, &p.b, &pt, &cover));
  pq_bytes_free(&pt); free(b);
  return p;
}
#endif
