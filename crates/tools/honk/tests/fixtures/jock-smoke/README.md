# jock-smoke fixture

A checked-in `kick` trap that is a real Jock compilation, consumed by
`../../jock_smoke.rs`.

- `smoke.jock` — the source, `func f(x: @) -> @ { x + x }; f(21)`. Provenance
  only: Jock's compiler is not in this tree, so this source cannot be rebuilt
  here, which is why the trap is shipped as a jam.
- `smoke.trap.jam` — the compiled trap (2.2 MB; `honk --arbitrary` grafts the
  whole hoon-138 prelude). Fire it with `kick smoke.trap.jam out.jam`.
- `smoke.product.jam` — the product it must fire to, `[%ok 42]`.

Built from the Jock repo with `honk` (the `honk-codex` binary) and fired under
`kick` at the pin `sigilante/nockchain @ 19b0bfdd` (`JetDispatchMode::Exact`).
The blob is opaque and not reproducible across honk or prelude versions; only
the product is pinned, so the smoke asserts `kick` fires this trap to it.

Needs ~1 GiB of eval stack (the suite's 256 MB constant-trap default OOMs on a
prelude-laden trap); the test sets `HONK_EVAL_STACK_WORDS` accordingly.
