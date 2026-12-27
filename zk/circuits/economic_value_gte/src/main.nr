// "The economic value I generated is at least V" (claim:economic-value-gte-V).
//
// The private input is the window's entries; the public inputs are the statement: which log, which
// window, and the total V in minor units. The public output is the log root, so the verifier can check
// the proof is about the log it asked about and not one the prover assembled.
//
// A completed task carries the value it generated in the leaf's fifth lane. Only tasks count: an
// incident, a collaboration or an assessment has no value to add, and reading one as a task would let a
// log inflate the total with entries that never earned anything.
//
// The sum is bounded on purpose. A u64 sum of sixteen values can wrap, and a wrapped total is a number
// that proves the opposite of what it says, so each entry is capped at 10^12 minor units (ten billion
// currency units) and the total is asserted to be below 2^53, which is the largest integer a reader can
// carry without losing precision.
use std::hash::poseidon2_permutation;

global MAX: u32 = 16;

/// The declared kind space: 1 task, 2 incident, 3 collaboration, 4 assessment, 5 failed task,
/// 6 dispute opened, 7 dispute closed. Declared once so a new claim does not re-open every circuit.
global MAX_KIND: u8 = 8;
global MAX_ENTRY_VALUE: u64 = 1_000_000_000_000;
global MAX_TOTAL: u64 = 9_007_199_254_740_992;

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
    min_value: pub u64,
) -> pub Field {
    let mut total: u64 = 0;
    let mut leaves: [Field; MAX] = [0; MAX];
    for i in 0..MAX {
        if present[i] {
            assert(entry_ids[i] != 0, "an entry needs an identity");
            assert(entry_time[i] >= window_start, "entry before the window");
            assert(entry_time[i] <= window_end, "entry after the window");
            assert((entry_kind[i] >= 1) & (entry_kind[i] <= MAX_KIND), "entry kind is outside the declared kind space");
            assert(entry_value[i] <= MAX_ENTRY_VALUE, "an entry's value is above the bound this circuit states");
            leaves[i] = leaf(entry_ids[i], entry_kind[i], entry_severity[i], entry_time[i], entry_value[i]);
            if entry_kind[i] == 1 {
                total += entry_value[i];
            }
        }
    }
    assert(total <= MAX_TOTAL, "the total is above the range a reader can carry without losing precision");
    assert(total >= min_value, "the value generated in this window is below the stated total");
    let mut root: Field = log_issuer;
    for i in 0..MAX {
        root = p2(root, leaves[i], 0, 0);
    }
    root
}
