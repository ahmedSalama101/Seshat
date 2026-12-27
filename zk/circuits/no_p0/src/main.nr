// "No P0 incident in this log over this window" (KRS-006 §7.3, claim:no-P0-incident).
//
// The private input is the window's entries. The public inputs are the statement: which log, which
// window. The public output is the root the log commits to, so a verifier that holds the log's
// published head for this window can check the proof is about that log and that window rather than
// one the prover chose. Nothing about the entries themselves is disclosed.
//
// The window holds at most MAX entries. A log with a longer window proves a narrower one, and the
// statement says which window it is; nothing is truncated silently.
use std::hash::poseidon2_permutation;

global MAX: u32 = 16;

/// The declared kind space: 1 task, 2 incident, 3 collaboration, 4 assessment, 5 failed task,
/// 6 dispute opened, 7 dispute closed. Declared once so a new claim does not re-open every circuit.
global MAX_KIND: u8 = 7;

/// One Poseidon2 permutation over a 4-wide state, first lane as the digest.
/// std exposes the permutation; the sponge that wraps it is not public in nargo 1.1.0.
fn p2(a: Field, b: Field, c: Field, d: Field) -> Field {
    poseidon2_permutation([a, b, c, d])[0]
}

/// A log entry: identity, kind (1 task, 2 incident), severity (0 is P0), and when it happened.
fn leaf(id: Field, kind: u8, severity: u8, time: u32, value: u64) -> Field {
    // Two permutations, so a leaf carries a fifth lane: the number the claim is about - an amount, a
    // client, a dispute - which does not fit in the eight-bit severity lane. The inner permutation is
    // what a leaf was before this lane existed, so the shape is one function, not two.
    let inner = p2(id, kind as Field, severity as Field, time as Field);
    p2(inner, value as Field, 0, 0)
}

fn main(
    entry_ids: [Field; MAX],
    entry_kind: [u8; MAX],
    entry_severity: [u8; MAX],
    entry_time: [u32; MAX],
    present: [bool; MAX],
    entry_value: [u64; MAX],
    log_issuer: pub Field,
    window_start: pub u32,
    window_end: pub u32,
) -> pub Field {
    let mut leaves: [Field; MAX] = [0; MAX];
    for i in 0..MAX {
        if present[i] {
            assert(entry_ids[i] != 0, "an entry needs an identity");
            assert(entry_time[i] >= window_start, "entry before the window");
            assert(entry_time[i] <= window_end, "entry after the window");
            assert((entry_kind[i] >= 1) & (entry_kind[i] <= MAX_KIND), "entry kind is outside the declared kind space");
            if entry_kind[i] == 2 {
                // severity 0 is a P0 incident; any incident inside the window must be above it
                assert(entry_severity[i] > 0, "a P0 incident is in the window");
            }
            leaves[i] = leaf(entry_ids[i], entry_kind[i], entry_severity[i], entry_time[i], entry_value[i]);
        }
    }
    let mut root: Field = log_issuer;
    for i in 0..MAX {
        root = p2(root, leaves[i], 0, 0);
    }
    root
}
