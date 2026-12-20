/* Part 5: security impact of an invalid bool byte in PqSessionOptions.
 * Bob requires a signed initiation (require_initiator_signature). Alice sends an UNSIGNED one.
 * With the flag byte = 1 Bob must refuse. What does he do with byte = 2, 3, 0xFE, 0xFF? */
#include "common.h"

int main(void) {
  printf("== A5: does an out-of-range bool byte silently disable a security option?\n");
  World w = world_new();
  int idx = 0;
  const unsigned char vals[] = {1, 2, 3, 0x80, 0xFE, 0xFF, 0};
  for (size_t v = 0; v < sizeof vals; v++) {
    uint8_t *b; size_t bl; world_bundle(&w, idx++ % 8, &b, &bl);
    PqSession *a = NULL; PqBytes m = {0};
    MUST_OK(pq_session_initiate(w.alice, b, bl, (const uint8_t *)"unsigned hello", 14, NULL, &a, &m));
    PqSessionOptions o; memset(&o, 0, sizeof o);
    ((unsigned char *)&o)[offsetof(PqSessionOptions, require_initiator_signature)] = vals[v];
    PqSession *s = NULL; PqBytes pt = {0}; bool cv;
    uint32_t c = pq_session_accept(w.bob, w.bob_store, m.ptr, m.len, &o, &s, &pt, &cv);
    printf("  require_initiator_signature byte = 0x%02x -> %s (code %u)\n", vals[v],
           c == PQ_OK ? "ACCEPTED the unsigned initiation" : "refused", c);
    if (c == PQ_OK) { pq_session_free(s); pq_bytes_free(&pt); }
    pq_session_free(a); pq_bytes_free(&m); free(b);
  }
  /* require_padding likewise: an unpadded session needs two classic identities; skip. */
  return 0;
}
