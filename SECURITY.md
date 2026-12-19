# Security policy

`cryptarch` is **experimental and has not been audited**. Please do not use it
to protect real people yet.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability
reporting ("Security" tab → "Report a vulnerability") on this repository.

Include what you found, how to reproduce it, and which version or commit.

We aim to acknowledge reports within 3 working days and to agree on a fix
and disclosure timeline within 14 days. Reporters are credited unless they
ask not to be.

## Supported versions

Only the latest `0.x` release and the `main` branch receive fixes.

## Scope

In scope: anything in this crate's own code and its use of dependencies
(wrong parameters, missing checks, secrets left in memory, timing leaks in
our glue code, spec deviations not listed in `docs/SPEC.md`).

Bugs in a dependency (`ml-kem`, `x25519-dalek`, ...) should go to that
project; tell us too so we can pin or patch.
