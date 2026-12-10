//! A `kick` smoke whose trap is a real Jock compile, checked in as a jam.
//!
//! The rest of the kick suite (`kick_cli.rs`) assembles every trap in-process,
//! on purpose, so it costs milliseconds and cannot rot against a checked-in
//! artifact. This fixture is the deliberate exception: its trap is the product
//! of Jock's compiler, which is not in this tree, so it cannot be assembled
//! here — a checked-in jam is the only way to fire a real Jock compilation
//! under `kick`. The source is `tests/fixtures/jock-smoke/smoke.jock`:
//!
//!     func f(x: @) -> @ { x + x }; f(21)
//!
//! A function-parameter read crosses a stack frame where a literal or a `let`
//! reads nothing, so this is the smallest Jock program its authors found that a
//! miscompiled minter gets wrong while the trivial forms slip through — which
//! is why it is worth firing end to end rather than a hand-built constant.
//!
//! The product is `[%ok 42]` (`smoke.product.jam`); `%ok` is Jock's run-harness
//! wrapper, and the bare answer `42` is the product's tail at axis 3.
//!
//! Unlike the constant traps, this one evaluates the whole hoon-138 prelude, so
//! it needs ~1 GiB of eval stack: the suite's 256 MB default OOMs on it.

use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

/// Eval stack for the prelude-laden trap. 256 MB (the constant-trap default in
/// `kick_cli.rs`) runs out of memory; 512 MB is the floor, 1 GiB is headroom.
const EVAL_STACK_WORDS: &str = "134217728"; // 1 GiB in 8-byte words

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/jock-smoke")
        .join(name)
}

fn fire(out: &Path, extra: &[&str]) -> std::process::ExitStatus {
    Command::new(env!("CARGO_BIN_EXE_kick"))
        .arg(fixture("smoke.trap.jam"))
        .arg(out)
        .args(extra)
        .env("HONK_EVAL_STACK_WORDS", EVAL_STACK_WORDS)
        .status()
        .expect("run kick")
}

/// Firing the whole product gives the pinned `[%ok 42]`, byte for byte.
#[test]
fn fires_a_jock_trap_to_its_pinned_product() {
    let dir = TempDir::new().unwrap();
    let out = dir.path().join("out.jam");
    assert!(fire(&out, &[]).success());
    assert_eq!(
        std::fs::read(&out).unwrap(),
        std::fs::read(fixture("smoke.product.jam")).unwrap(),
    );
}

/// Axis 3 selects the bare answer `42` out of the `[%ok 42]` wrapper.
#[test]
fn axis_three_is_the_bare_answer() {
    let dir = TempDir::new().unwrap();
    let out = dir.path().join("out.jam");
    assert!(fire(&out, &["3"]).success());
    // jam of the atom 42
    assert_eq!(std::fs::read(&out).unwrap(), [0x50, 0x15]);
}
