# ffi-attack

Hostile calls into `bindings/` (C ABI, facade, UniFFI). Run `./run.sh`. Nothing here is built by the main crate.

| File | Attacks |
|---|---|
| `attack1.c` | NULLs, exact-size buffers (heap, so ASan sees overflow), wrong lengths, "nothing written on error", filled/odd output structs, cover vs empty plaintext, count limits, blob/key swaps |
| `attack2.c` | lifecycle misuse in forked children: double free, use after free, wrong-type free and calls, forged `PqBytes`, oversized or off-by-one lengths |
| `attack3.c` | mutation fuzzing of every importer/consumer; a result of `PQ_ERROR_INTERNAL` (99) means a panic was caught |
| `attack4.c` | 8 threads on one session, marker-vs-blob consistency of concurrent saves, invalid `bool` bytes in options |
| `attack5.c` | security impact of an invalid `bool` byte (`require_initiator_signature`) |
| `leakcheck/` | Rust tests with a block-retaining allocator: secrets in freed heap on the C path; hostile buffers into the UniFFI converter and scaffolding |

LeakSanitizer does not exist on macOS arm64 (`bindings/c/run-test.sh` claims ASan+LSan; LSan only works on Linux).
