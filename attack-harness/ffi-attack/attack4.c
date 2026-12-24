/* Part 4: threads, save-marker semantics, invalid bool bytes, replay/state checks at the ABI. */
#include "common.h"
#include <pthread.h>

#define THREADS 8
#define PER 100

typedef struct { PqSession *a; uint8_t *msgs[THREADS * PER]; size_t lens[THREADS * PER]; int tid; uint8_t key[32];
                 uint8_t *blob[THREADS * 6]; size_t blen[THREADS * 6]; uint8_t mk[THREADS * 6][24]; int nsaves; } Shared;
static Shared S;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

static void *encrypt_thread(void *arg) {
  int t = (int)(intptr_t)arg;
  for (int i = 0; i < PER; i++) {
    char m[32]; int ml = snprintf(m, sizeof m, "t%d-m%d", t, i);
    PqBytes o = {0}; uint32_t c = pq_session_encrypt(S.a, (const uint8_t *)m, (size_t)ml, &o);
    if (c != PQ_OK) { printf("  FAIL encrypt thread %d: %u\n", t, c); g_fail++; continue; }
    S.msgs[t * PER + i] = o.ptr; S.lens[t * PER + i] = o.len;
    if (i % 20 == 5) {
      PqBytes b = {0}; uint8_t mk[24];
      c = pq_session_export_with_marker(S.a, S.key, 32, &b, mk, 24);
      if (c != PQ_OK) { printf("  FAIL export thread %d: %u\n", t, c); g_fail++; continue; }
      pthread_mutex_lock(&mu); int k = S.nsaves++; S.blob[k] = b.ptr; S.blen[k] = b.len; memcpy(S.mk[k], mk, 24); pthread_mutex_unlock(&mu);
    }
  }
  return NULL;
}

typedef struct { PqSession *b; int from, to; int ok, bad; } DecArg;
static DecArg D[THREADS];
static void *decrypt_thread(void *arg) {
  DecArg *d = arg;
  for (int i = d->from; i < d->to; i++) {
    PqBytes pt = {0}; bool cv; uint32_t c = pq_session_decrypt(d->b, S.msgs[i], S.lens[i], &pt, &cv);
    if (c == PQ_OK && !cv && pt.ptr) { d->ok++; pq_bytes_free(&pt); } else { d->bad++; if (d->bad < 3) printf("  decrypt %d -> %u\n", i, c); }
  }
  return NULL;
}

static uint64_t gen_of(const uint8_t *mk) { uint64_t g = 0; for (int i = 16; i < 24; i++) g = g << 8 | mk[i]; return g; }

int main(void) {
  printf("== A4: concurrency and save-marker consistency\n");
  World w = world_new();
  /* first message through a normal pair so bob can send/receive */
  Pair p = pair_new(&w, 0, NULL);
  memcpy(S.key, w.key, 32); S.a = p.a;
  pthread_t th[THREADS];
  for (int t = 0; t < THREADS; t++) pthread_create(&th[t], NULL, encrypt_thread, (void *)(intptr_t)t);
  for (int t = 0; t < THREADS; t++) pthread_join(th[t], NULL);
  printf("  %d threads x %d encrypts done, %d saves taken concurrently\n", THREADS, PER, S.nsaves);

  /* Bob decrypts them all, from 8 threads at once, in arbitrary (thread-interleaved) order */
  for (int t = 0; t < THREADS; t++) { D[t] = (DecArg){ p.b, t * PER, (t + 1) * PER, 0, 0 }; pthread_create(&th[t], NULL, decrypt_thread, &D[t]); }
  int ok = 0, bad = 0;
  for (int t = 0; t < THREADS; t++) { pthread_join(th[t], NULL); ok += D[t].ok; bad += D[t].bad; }
  CHECK(ok == THREADS * PER && bad == 0, "concurrent decrypt: %d ok, %d failed (expected all ok)", ok, bad);
  /* replay of everything must fail */
  int replay_ok = 0;
  for (int i = 0; i < THREADS * PER; i++) { PqBytes pt = {0}; bool cv; if (pq_session_decrypt(p.b, S.msgs[i], S.lens[i], &pt, &cv) == PQ_OK) { replay_ok++; pq_bytes_free(&pt); } }
  CHECK(replay_ok == 0, "%d replays accepted", replay_ok);

  /* markers taken together with blobs: each blob imports with its own marker; markers order the blobs */
  int bad_pairs = 0, order_viol = 0, n = S.nsaves;
  for (int i = 0; i < n; i++) {
    PqSession *s = NULL; uint32_t c = pq_session_import(w.key, 32, S.blob[i], S.blen[i], S.mk[i], 24, &s);
    if (c != PQ_OK) bad_pairs++; else pq_session_free(s);
    for (int j = 0; j < n; j++) {
      if (i == j) continue;
      PqSession *s2 = NULL; c = pq_session_import(w.key, 32, S.blob[i], S.blen[i], S.mk[j], 24, &s2);
      int expect_stale = gen_of(S.mk[j]) > gen_of(S.mk[i]);
      if (expect_stale != (c == PQ_ERROR_STALE_STATE) || (!expect_stale && c != PQ_OK)) { order_viol++; if (order_viol < 4) printf("  blob %d (gen %llu) with marker %d (gen %llu): code %u\n", i, (unsigned long long)gen_of(S.mk[i]), j, (unsigned long long)gen_of(S.mk[j]), c); }
      if (c == PQ_OK) pq_session_free(s2);
    }
  }
  CHECK(bad_pairs == 0, "%d blobs failed to import with their own marker", bad_pairs);
  CHECK(order_viol == 0, "%d marker-ordering violations among %d concurrent saves", order_viol, n);

  /* a failed decrypt must not bump the save marker; a successful one must */
  uint8_t m0[24], m1[24], m2[24];
  pq_session_save_marker(p.b, m0, 24);
  PqBytes pt = {0}; bool cv; uint8_t junk[40]; memset(junk, 3, sizeof junk);
  CHECK(pq_session_decrypt(p.b, junk, sizeof junk, &pt, &cv) != PQ_OK, "junk decrypts?!");
  pq_session_save_marker(p.b, m1, 24);
  CHECK(memcmp(m0, m1, 24) == 0, "failed decrypt changed the save marker");
  PqBytes e = {0}; MUST_OK(pq_session_encrypt(p.a, (const uint8_t *)"next", 4, &e));
  MUST_OK(pq_session_decrypt(p.b, e.ptr, e.len, &pt, &cv)); pq_bytes_free(&pt); pq_bytes_free(&e);
  pq_session_save_marker(p.b, m2, 24);
  CHECK(gen_of(m2) > gen_of(m1), "successful decrypt did not advance the marker (%llu -> %llu)", (unsigned long long)gen_of(m1), (unsigned long long)gen_of(m2));

  printf("== A4b: invalid bool bytes in PqSessionOptions (C _Bool is always 0/1; other languages can write any byte)\n");
  for (int val = 0; val <= 3; val++) {
    PqSessionOptions o; memset(&o, 0, sizeof o);
    unsigned char *raw = (unsigned char *)&o;
    raw[offsetof(PqSessionOptions, sign_initiator)] = (unsigned char)val;
    raw[offsetof(PqSessionOptions, post_quantum_ratchet)] = (unsigned char)val;
    uint8_t *b; size_t bl; world_bundle(&w, 5 + (val % 3), &b, &bl);
    PqSession *s = NULL; PqBytes m = {0};
    uint32_t c = pq_session_initiate(w.alice, b, bl, (const uint8_t *)"x", 1, &o, &s, &m);
    bool signedf = false, pqr = false;
    if (c == PQ_OK) { pq_session_initiator_signed(s, &signedf); pq_session_has_post_quantum_ratchet(s, &pqr); }
    printf("  bool byte = %d -> code %u, initiator_signed=%d, pq_ratchet=%d\n", val, c, signedf, pqr);
    if (c == PQ_OK) { pq_session_free(s); pq_bytes_free(&m); }
    free(b);
  }
  /* same through the out flag side: is a returned bool always 0/1? */
  { bool f; uint8_t *raw = (uint8_t *)&f; memset(raw, 0xAB, 1); pq_session_is_padded(p.a, &f); CHECK(*raw <= 1, "out bool byte is %u", *raw); }

  printf("A4 done: %d failures\n", g_fail);
  return g_fail ? 1 : 0;
}
