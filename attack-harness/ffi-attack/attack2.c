/* Part 2: lifecycle misuse. Each case runs in a forked child so that a crash
 * is reported and the next case still runs. Expected: C callers who break the
 * documented contract get UB; the point is to see WHICH misuses the library
 * detects gracefully and which are silent memory corruption. */
#include "common.h"
#include <unistd.h>
#include <sys/wait.h>
#include <fcntl.h>

static World W; static Pair P;

typedef void (*CaseFn)(void);

static void run_case(const char *name, const char *classification, CaseFn fn) {
  char path[256]; snprintf(path, sizeof path, "/private/tmp/claude-503/s/029317053447/scratchpad/ffi-target/case-%d.err", getpid());
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644); dup2(fd, 2); close(fd);
    fn();
    _exit(0);
  }
  int st = 0; waitpid(pid, &st, 0);
  char verdict[200] = "no crash, no sanitizer report";
  FILE *f = fopen(path, "r");
  char line[400], first[300] = "", kind[120] = "";
  if (f) {
    while (fgets(line, sizeof line, f)) {
      if (!kind[0] && strstr(line, "ERROR: AddressSanitizer:")) { char *p = strstr(line, "AddressSanitizer:"); snprintf(kind, sizeof kind, "%.100s", p + 18); char *nl = strchr(kind, '\n'); if (nl) *nl = 0; }
      if (!kind[0] && strstr(line, "runtime error:")) { snprintf(kind, sizeof kind, "UBSan %.100s", strstr(line, "runtime error:") + 15); char *nl = strchr(kind, '\n'); if (nl) *nl = 0; }
      if (!first[0] && (strstr(line, "unsafe precondition") || strstr(line, "panicked"))) { snprintf(first, sizeof first, "%.200s", line); char *nl = strchr(first, '\n'); if (nl) *nl = 0; }
    }
    fclose(f);
  }
  if (kind[0]) snprintf(verdict, sizeof verdict, "SANITIZER: %s", kind);
  else if (first[0]) snprintf(verdict, sizeof verdict, "ABORT: %s", first);
  else if (WIFSIGNALED(st)) snprintf(verdict, sizeof verdict, "killed by signal %d", WTERMSIG(st));
  else if (WEXITSTATUS(st) != 0) snprintf(verdict, sizeof verdict, "exit status %d", WEXITSTATUS(st));
  printf("%-46s [%s]\n     -> %s\n", name, classification, verdict);
}

/* ---- cases ---- */
static void c_double_free_session(void) { pq_session_free(P.a); pq_session_free(P.a); }
static void c_use_after_free_session(void) { PqSession *s = P.a; pq_session_free(s); PqBytes o = {0}; pq_session_encrypt(s, (const uint8_t *)"x", 1, &o); }
static void c_double_free_identity(void) { pq_identity_free(W.alice); pq_identity_free(W.alice); }
static void c_use_after_free_identity(void) { PqIdentity *i = W.alice; pq_identity_free(i); PqBytes o = {0}; pq_identity_public_key(i, &o); }
static void c_double_free_upload(void) { pq_upload_free(W.upload); pq_upload_free(W.upload); }
static void c_borrowed_bundle_after_free(void) {
  const uint8_t *p; size_t l; pq_upload_bundle(W.upload, 0, &p, &l); pq_upload_free(W.upload);
  volatile uint8_t x = p[0]; (void)x; }
static void c_free_session_with_identity_free(void) { pq_identity_free((PqIdentity *)P.a); }
static void c_free_identity_with_session_free(void) { pq_session_free((PqSession *)W.alice); }
static void c_free_prekeys_with_identity_free(void) { pq_identity_free((PqIdentity *)W.bob_store); }
static void c_type_confusion_encrypt_on_identity(void) { PqBytes o = {0}; uint32_t c = pq_session_encrypt((const PqSession *)W.alice, (const uint8_t *)"x", 1, &o); printf("code=%u\n", c); }
static void c_type_confusion_encrypt_on_prekeys(void) { PqBytes o = {0}; uint32_t c = pq_session_encrypt((const PqSession *)W.bob_store, (const uint8_t *)"x", 1, &o); printf("code=%u\n", c); }
static void c_type_confusion_export_on_session(void) { PqBytes o = {0}; uint32_t c = pq_identity_export((const PqIdentity *)P.a, W.key, 32, &o); printf("code=%u len=%zu\n", c, o.len); }
static void c_free_upload_with_free(void) { free(W.upload); }
static void c_bytes_free_twice_via_copy(void) {
  PqBytes o = {0}; pq_session_encrypt(P.a, (const uint8_t *)"x", 1, &o); PqBytes copy = o; pq_bytes_free(&o); pq_bytes_free(&copy); }
static void c_bytes_free_inflated_len(void) {
  PqBytes o = {0}; pq_session_encrypt(P.a, (const uint8_t *)"x", 1, &o); o.len += 64; pq_bytes_free(&o); }
static void c_bytes_free_foreign_ptr(void) { PqBytes o = { malloc(16), 16 }; pq_bytes_free(&o); }
static void c_bytes_free_on_stack(void) { uint8_t buf[16] = {0}; PqBytes o = { buf, 16 }; pq_bytes_free(&o); }
static void c_len_isize_max_plus_1(void) { uint8_t b[8] = {0}; PqBytes o = {0}; bool c; uint32_t r = pq_session_decrypt(P.b, b, (size_t)1 << 63, &o, &c); printf("code=%u\n", r); }
static void c_len_size_max(void) { uint8_t b[8] = {0}; PqBytes o = {0}; bool c; uint32_t r = pq_session_decrypt(P.b, b, SIZE_MAX, &o, &c); printf("code=%u\n", r); }
static void c_len_huge_valid_mapping(void) { /* 4 GiB claimed, only 8 bytes real: a plain over-read */
  uint8_t *b = malloc(8); memset(b, 0, 8); PqBytes o = {0}; bool c; uint32_t r = pq_session_decrypt(P.b, b, (size_t)1 << 32, &o, &c); printf("code=%u\n", r); }
static void c_len_off_by_one_over_read(void) { uint8_t *b = malloc(100); memset(b, 7, 100); PqBytes o = {0}; bool c; uint32_t r = pq_session_decrypt(P.b, b, 101, &o, &c); printf("code=%u\n", r); }
static void c_key_len_over_read(void) { uint8_t *k = malloc(32); memset(k, 1, 32); PqBytes o = {0}; uint32_t r = pq_session_export(P.a, k, 33, &o); printf("code=%u\n", r); }
static void c_use_after_free_pq_bytes_plaintext(void) {
  PqBytes o = {0}; pq_session_encrypt(P.a, (const uint8_t *)"x", 1, &o); uint8_t *p = o.ptr; pq_bytes_free(&o); volatile uint8_t x = p[0]; (void)x; }
static void c_pinned_peer_len_over_read(void) { uint8_t *k = malloc(10); memset(k, 0, 10); PqSessionOptions op; memset(&op, 0, sizeof op); op.pinned_peer = k; op.pinned_peer_len = 2000;
  uint8_t *b; size_t bl; world_bundle(&W, 1, &b, &bl); PqSession *s = NULL; PqBytes m = {0}; uint32_t r = pq_session_initiate(W.alice, b, bl, (const uint8_t *)"x", 1, &op, &s, &m); printf("code=%u\n", r); }
static void c_options_uninit_padding(void) { /* options struct from malloc (uninitialised) with only needed fields set */
  PqSessionOptions *op = malloc(sizeof *op); op->post_quantum_ratchet = false; op->sign_initiator = false; op->require_initiator_signature = false; op->pinned_peer = NULL; op->pinned_peer_len = 0; op->require_padding = false;
  uint8_t *b; size_t bl; world_bundle(&W, 2, &b, &bl); PqSession *s = NULL; PqBytes m = {0}; uint32_t r = pq_session_initiate(W.alice, b, bl, (const uint8_t *)"x", 1, op, &s, &m); printf("code=%u\n", r); }
static void c_pq_error_message_ptr_is_static(void) { const char *s = pq_error_message(6); char *w = (char *)s; w[0] = 'X'; /* writing to a static string: expected to crash (read-only) */ }

int main(void) {
  printf("== A2: lifecycle misuse (each in a forked child; sanitizer/abort reported)\n");
  W = world_new(); P = pair_new(&W, 0, NULL);
  struct { const char *n; const char *cls; CaseFn f; } cases[] = {
    { "double pq_session_free", "contract: free once", c_double_free_session },
    { "use after pq_session_free", "contract", c_use_after_free_session },
    { "double pq_identity_free", "contract", c_double_free_identity },
    { "use after pq_identity_free", "contract", c_use_after_free_identity },
    { "double pq_upload_free", "contract", c_double_free_upload },
    { "borrowed bundle ptr after pq_upload_free", "contract: valid until freed", c_borrowed_bundle_after_free },
    { "pq_identity_free(session handle)", "wrong-type free", c_free_session_with_identity_free },
    { "pq_session_free(identity handle)", "wrong-type free", c_free_identity_with_session_free },
    { "pq_identity_free(prekey-store handle)", "wrong-type free", c_free_prekeys_with_identity_free },
    { "pq_session_encrypt(identity handle)", "type confusion", c_type_confusion_encrypt_on_identity },
    { "pq_session_encrypt(prekey-store handle)", "type confusion", c_type_confusion_encrypt_on_prekeys },
    { "pq_identity_export(session handle)", "type confusion", c_type_confusion_export_on_session },
    { "free() on a PqUpload handle", "wrong deallocator", c_free_upload_with_free },
    { "pq_bytes_free twice via struct copy", "contract", c_bytes_free_twice_via_copy },
    { "pq_bytes_free with len inflated by 64", "contract", c_bytes_free_inflated_len },
    { "pq_bytes_free on malloc'd memory", "wrong allocator", c_bytes_free_foreign_ptr },
    { "pq_bytes_free on stack memory", "contract", c_bytes_free_on_stack },
    { "use of plaintext after pq_bytes_free", "contract", c_use_after_free_pq_bytes_plaintext },
    { "decrypt len = 2^63", "length > isize::MAX", c_len_isize_max_plus_1 },
    { "decrypt len = SIZE_MAX", "length > isize::MAX", c_len_size_max },
    { "decrypt len = 2^32, 8-byte buffer", "over-read by caller", c_len_huge_valid_mapping },
    { "decrypt len = buffer+1", "off-by-one over-read", c_len_off_by_one_over_read },
    { "export key_len 33 for a 32-byte key buffer", "off-by-one over-read", c_key_len_over_read },
    { "pinned_peer_len = 2000 for a 10-byte buffer", "over-read by caller", c_pinned_peer_len_over_read },
    { "options struct from malloc, fields set", "should be fine", c_options_uninit_padding },
    { "write into pq_error_message() string", "read-only static", c_pq_error_message_ptr_is_static },
  };
  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
    /* fresh world per case so one free does not poison the next */
    W = world_new(); P = pair_new(&W, 0, NULL);
    run_case(cases[i].n, cases[i].cls, cases[i].f);
  }
  return 0;
}
