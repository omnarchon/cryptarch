/* Part 3: mutation fuzzing of every consumer of untrusted bytes through the C ABI.
 * Any PQ_ERROR_INTERNAL (99) means a panic was caught inside the library: report it.
 * usage: attack3 [iterations-per-target] [seed] */
#include "common.h"

static uint64_t rs;
static uint64_t rnd(void) { rs += 0x9E3779B97F4A7C15ull; uint64_t z = rs; z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull; z = (z ^ (z >> 27)) * 0x94D049BB133111EBull; return z ^ (z >> 31); }
static size_t below(size_t n) { return n ? (size_t)(rnd() % n) : 0; }

/* returns a malloc'd mutated copy of src (exact-size allocation so ASan sees over-reads by the library) */
static uint8_t *mutate(const uint8_t *src, size_t len, size_t *out_len) {
  size_t cap = len + 256; uint8_t *t = malloc(cap ? cap : 1); size_t n = len;
  if (len) memcpy(t, src, len);
  int ops = 1 + (int)below(3);
  while (ops--) {
    switch (below(8)) {
      case 0: if (n) t[below(n < 200 ? n : 200)] ^= (uint8_t)(1u << below(8)); break;
      case 1: if (n) t[below(n)] = (uint8_t)rnd(); break;
      case 2: n = below(n + 1); break;
      case 3: { size_t k = 1 + below(64); if (n + k <= cap) { for (size_t i = 0; i < k; i++) t[n + i] = (uint8_t)rnd(); n += k; } } break;
      case 4: if (n >= 4) { size_t p = below(n - 3); uint32_t v[] = {0, 1, 0x7fffffff, 0x80000000u, 0xffffffffu}; uint32_t x = v[below(5)]; t[p] = x >> 24; t[p+1] = x >> 16; t[p+2] = x >> 8; t[p+3] = x; } break;
      case 5: if (n > 1) { size_t p = below(n); size_t k = 1 + below(n - p); if (k > 48) k = 48; memset(t + p, 0, k); } break;
      case 6: if (n > 2) { size_t p = below(n); size_t k = 1 + below(n - p); if (k > 64) k = 64; memmove(t + p, t + below(n - k + 1), k); } break;
      default: if (n) { size_t p = below(n); memmove(t + p, t + p + 1, n - p - 1); n--; } break;
    }
  }
  /* exact-size copy */
  uint8_t *r = malloc(n ? n : 1); if (n) memcpy(r, t, n); free(t); *out_len = n; return r;
}

#define NCODES 128
typedef struct { const char *name; unsigned long hist[NCODES]; unsigned long internal; } Tally;
static void tally(Tally *t, uint32_t c, const uint8_t *in, size_t len) {
  t->hist[c < NCODES ? c : NCODES - 1]++;
  if (c == PQ_ERROR_INTERNAL && t->internal++ < 3) {
    printf("  !! %s returned INTERNAL (a caught panic). input %zu bytes, head:", t->name, len);
    for (size_t i = 0; i < len && i < 32; i++) printf(" %02x", in[i]);
    printf("\n");
    char path[200]; snprintf(path, sizeof path, "/private/tmp/claude-503/s/029317053447/scratchpad/ffi-target/internal-%s-%lu.bin", t->name, t->internal);
    FILE *f = fopen(path, "wb"); if (f) { fwrite(in, 1, len, f); fclose(f); }
  }
}
static void report(Tally *t) {
  printf("  %-26s", t->name);
  for (int i = 0; i < NCODES; i++) if (t->hist[i]) printf(" %s%d:%lu", i == NCODES - 1 ? ">=" : "", i, t->hist[i]);
  printf("%s\n", t->internal ? "   <-- INTERNAL PRESENT" : "");
  g_fail += t->internal ? 1 : 0;
}

int main(int argc, char **argv) {
  unsigned long iters = argc > 1 ? strtoul(argv[1], 0, 10) : 2000;
  rs = argc > 2 ? strtoull(argv[2], 0, 10) : 1;
  printf("== A3: mutation fuzzing through the C ABI (%lu iterations per target, seed %llu)\n", iters, (unsigned long long)rs);
  World w = world_new();
  Pair p = pair_new(&w, 0, NULL);
  uint8_t *bundle; size_t bundle_len; world_bundle(&w, 3, &bundle, &bundle_len);
  PqBytes msg = {0}; MUST_OK(pq_session_encrypt(p.a, (const uint8_t *)"seed message", 12, &msg));
  PqBytes pqmsg = {0}; /* a post-quantum session's first message */
  PqSessionOptions pqo; memset(&pqo, 0, sizeof pqo); pqo.post_quantum_ratchet = true;
  { uint8_t *b2; size_t bl2; world_bundle(&w, 4, &b2, &bl2); PqSession *s = NULL; MUST_OK(pq_session_initiate(w.alice, b2, bl2, (const uint8_t *)"pq", 2, &pqo, &s, &pqmsg)); pq_session_free(s); free(b2); }
  PqBytes idblob = {0}, sblob = {0}, kblob = {0}, ipub = {0};
  MUST_OK(pq_identity_export(w.alice, w.key, 32, &idblob));
  MUST_OK(pq_session_export(p.a, w.key, 32, &sblob));
  MUST_OK(pq_prekeys_export(w.bob_store, w.key, 32, &kblob));
  MUST_OK(pq_identity_public_key(w.bob, &ipub));
  uint8_t marker[24]; MUST_OK(pq_session_save_marker(p.a, marker, 24));

  Tally t_kind = {"pq_message_kind"}, t_init = {"pq_session_initiate"}, t_pin = {"initiate(pinned_peer)"}, t_acc = {"pq_session_accept"},
        t_dec = {"pq_session_decrypt"}, t_simp = {"pq_session_import"}, t_mark = {"pq_session_import(marker)"}, t_iimp = {"pq_identity_import"},
        t_kimp = {"pq_prekeys_import"}, t_key = {"import(mutated key)"};

  for (unsigned long i = 0; i < iters; i++) {
    size_t n; uint8_t *x; uint32_t c, kind;

    x = mutate(msg.ptr, msg.len, &n); c = pq_message_kind(x, n, &kind); tally(&t_kind, c, x, n); free(x);

    x = mutate(bundle, bundle_len, &n);
    { PqSession *s = NULL; PqBytes m = {0}; c = pq_session_initiate(w.alice, x, n, (const uint8_t *)"hi", 2, NULL, &s, &m); tally(&t_init, c, x, n); if (c == PQ_OK) { pq_session_free(s); pq_bytes_free(&m); } }
    { PqSessionOptions o; memset(&o, 0, sizeof o); size_t pn; uint8_t *pin = mutate(ipub.ptr, ipub.len, &pn); o.pinned_peer = pin; o.pinned_peer_len = pn;
      PqSession *s = NULL; PqBytes m = {0}; c = pq_session_initiate(w.alice, bundle, bundle_len, (const uint8_t *)"hi", 2, &o, &s, &m); tally(&t_pin, c, pin, pn); if (c == PQ_OK) { pq_session_free(s); pq_bytes_free(&m); } free(pin); }
    free(x);

    x = mutate(i % 2 ? p.first.ptr : pqmsg.ptr, i % 2 ? p.first.len : pqmsg.len, &n);
    { PqSession *s = NULL; PqBytes pt = {0}; bool cv; c = pq_session_accept(w.bob, w.bob_store, x, n, NULL, &s, &pt, &cv); tally(&t_acc, c, x, n); if (c == PQ_OK) { pq_session_free(s); pq_bytes_free(&pt); } } free(x);

    x = mutate(msg.ptr, msg.len, &n);
    { PqBytes pt = {0}; bool cv; c = pq_session_decrypt(p.b, x, n, &pt, &cv); tally(&t_dec, c, x, n); if (c == PQ_OK) pq_bytes_free(&pt); } free(x);

    x = mutate(sblob.ptr, sblob.len, &n);
    { PqSession *s = NULL; c = pq_session_import(w.key, 32, x, n, NULL, 0, &s); tally(&t_simp, c, x, n); if (c == PQ_OK) pq_session_free(s); } free(x);
    { size_t mn; uint8_t *mm = mutate(marker, 24, &mn); PqSession *s = NULL; c = pq_session_import(w.key, 32, sblob.ptr, sblob.len, mm, mn, &s); tally(&t_mark, c, mm, mn); if (c == PQ_OK) pq_session_free(s); free(mm); }
    { size_t kn; uint8_t *kk = mutate(w.key, 32, &kn); PqSession *s = NULL; c = pq_session_import(kk, kn, sblob.ptr, sblob.len, NULL, 0, &s); tally(&t_key, c, kk, kn); if (c == PQ_OK) pq_session_free(s); free(kk); }

    x = mutate(idblob.ptr, idblob.len, &n);
    { PqIdentity *id = NULL; c = pq_identity_import(w.key, 32, x, n, &id); tally(&t_iimp, c, x, n); if (c == PQ_OK) pq_identity_free(id); } free(x);

    x = mutate(kblob.ptr, kblob.len, &n);
    { PqPreKeyStore *s = NULL; c = pq_prekeys_import(w.key, 32, x, n, NULL, 0, &s); tally(&t_kimp, c, x, n); if (c == PQ_OK) pq_prekeys_free(s); } free(x);
  }
  Tally *all[] = { &t_kind, &t_init, &t_pin, &t_acc, &t_dec, &t_simp, &t_mark, &t_key, &t_iimp, &t_kimp };
  for (size_t i = 0; i < sizeof all / sizeof *all; i++) report(all[i]);
  printf("A3 done: %d targets with INTERNAL results\n", g_fail);
  return g_fail ? 1 : 0;
}
