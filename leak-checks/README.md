# leak-checks

Checks that secrets do not survive in **freed** heap memory (security review
finding F2, December 2026). A test allocator keeps every block freed during a
measured operation instead of returning it, then the test searches those
blocks for keys read back from the session's saved state. Anything wiped
before being freed shows up as zeros; a stale copy is a failure.

Separate crate because the allocator needs `unsafe`, which the library
forbids. Run single-threaded (the allocator is global):

    cd leak-checks && cargo test --release -- --test-threads=1
