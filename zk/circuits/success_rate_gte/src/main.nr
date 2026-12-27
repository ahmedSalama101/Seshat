// "My success rate is at least R percent" (claim:success-rate-gte-R).
//
// The private input is the window's entries; the public inputs are the statement: which log, which
// window, and the rate R in whole percent. The public output is the log root, so the verifier can check
// the proof is about the log it asked about and not one the prover assembled.
//
// A completed task is entry kind 1 and a failed task is entry kind 5, so both halves of the rate come
// from the same log and neither can be counted as the other. The comparison is cross-multiplied -
// completed x 100 >= R x (completed + failed) - so no division enters and no rounding can lift a rate
// over the line. A window with no tasks at all is refused: a rate over nothing is not a rate.
use std::hash::poseidon2_permutation;

global MAX: u32 = 16;

/// The declared kind space: 1 task, 2 incident, 3 collaboration, 4 assessment, 5 failed task,
/// 6 dispute opened, 7 dispute closed. Declared once so a new claim does not re-open every circuit.
global MAX_KIND: u8 = 7;
global MAX_RATE: u32 = 100;

fn p2(a: Field, b: Field, c: Field, d: Field) -> Field {
    poseidon2_permutation([a, b, c, d])[0]
}

fn leaf(id: Field, kind: u8, severity: u8, time: u32, value: u64) -> Field {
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
    min_rate: pub u32,
) -> pub Field {
    let mut completed: u32 = 0;
    let mut failed: u32 = 0;
    let mut leaves: [Field; MAX] = [0; MAX];
    for i in 0..MAX {
        if present[i] {
            assert(entry_ids[i] != 0, "an entry needs an identity");
            assert(entry_time[i] >= window_start, "entry before the window");
            assert(entry_time[i] <= window_end, "entry after the window");
            assert((entry_kind[i] >= 1) & (entry_kind[i] <= MAX_KIND), "entry kind is outside the declared kind space");
            leaves[i] = leaf(entry_ids[i], entry_kind[i], entry_severity[i], entry_time[i], entry_value[i]);
            if entry_kind[i] == 1 {
                completed += 1;
            }
            if entry_kind[i] == 5 {
                failed += 1;
            }
        }
    }
    assert(completed + failed > 0, "a success rate needs at least one task in the window");
    assert(min_rate <= MAX_RATE, "a rate is at most 100 percent");
    assert(completed * MAX_RATE >= min_rate * (completed + failed), "the success rate is below the stated rate");
    let mut root: Field = log_issuer;
    for i in 0..MAX {
        root = p2(root, leaves[i], 0, 0);
    }
    root
}
