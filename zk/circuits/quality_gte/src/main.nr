// "The assessed quality is at least Q" (KRS-006 §7.3, claim:quality-gte-Q).
//
// The private input is the window's entries; the public inputs are the statement: which log, which
// window, and the score Q. The public output is the log root, so the verifier can check the proof is
// about the log it asked about and not one the prover assembled.
//
// The quality of a completed task rides in the leaf's `severity` lane, which the task circuits leave
// free, so one leaf and one root answer this claim and the task count together. "Assessed quality" is
// the mean over the window's completed tasks - the same thing C4 calls avg_quality_score - and the
// comparison is done in integers: the sum is compared against Q * count, so no division enters the
// circuit and no rounding can make a score pass that did not.
use std::hash::poseidon2_permutation;

global MAX: u32 = 16;

/// The declared kind space: 1 task, 2 incident, 3 collaboration, 4 assessment, 5 failed task,
/// 6 dispute opened, 7 dispute closed. Declared once so a new claim does not re-open every circuit.
global MAX_KIND: u8 = 7;
global MAX_QUALITY: u32 = 100;

fn p2(a: Field, b: Field, c: Field, d: Field) -> Field {
    poseidon2_permutation([a, b, c, d])[0]
}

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
    min_quality: pub u32,
) -> pub Field {
    let mut count: u32 = 0;
    let mut total: u32 = 0;
    let mut leaves: [Field; MAX] = [0; MAX];
    for i in 0..MAX {
        if present[i] {
            assert(entry_ids[i] != 0, "an entry needs an identity");
            assert(entry_time[i] >= window_start, "entry before the window");
            assert(entry_time[i] <= window_end, "entry after the window");
            assert((entry_kind[i] >= 1) & (entry_kind[i] <= MAX_KIND), "entry kind is outside the declared kind space");
            leaves[i] = leaf(entry_ids[i], entry_kind[i], entry_severity[i], entry_time[i], entry_value[i]);
            if entry_kind[i] == 1 {
                assert((entry_severity[i] as u32) <= MAX_QUALITY, "a quality score is 0..100");
                count += 1;
                total += entry_severity[i] as u32;
            }
        }
    }
    assert(count > 0, "a quality claim needs at least one completed task in the window");
    assert(total >= min_quality * count, "the assessed quality is below the stated score");
    let mut root: Field = log_issuer;
    for i in 0..MAX {
        root = p2(root, leaves[i], 0, 0);
    }
    root
}
