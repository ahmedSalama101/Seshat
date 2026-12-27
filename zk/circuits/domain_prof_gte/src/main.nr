// "My proficiency in {domain} is at least X" (KRS-006 §7.3, claim:domain-proficiency-gte).
//
// The private input is the guild's assessments over the window; the public inputs are the statement:
// which log, which window, which domain, and the score X. The public output is the log root, so the
// verifier can check the proof is about the log it asked about and not one the prover assembled.
//
// An assessment is its own entry kind (4): the entry's id is the domain, and the leaf's `severity` lane
// carries the score as a whole percent, which is what an eight-bit lane can hold. When a domain has more
// than one assessment in the window, the latest one is the claim: an assessment is a statement about a
// moment, so the most recent moment is what the agent's proficiency is now, and taking the best one
// instead would let a good day answer for a bad year.
use std::hash::poseidon2_permutation;

global MAX: u32 = 16;

/// The declared kind space: 1 task, 2 incident, 3 collaboration, 4 assessment, 5 failed task,
/// 6 dispute opened, 7 dispute closed. Declared once so a new claim does not re-open every circuit.
global MAX_KIND: u8 = 7;
global MAX_SCORE: u32 = 100;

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
    domain: pub Field,
    min_proficiency: pub u32,
) -> pub Field {
    let mut leaves: [Field; MAX] = [0; MAX];
    let mut found: bool = false;
    let mut latest_time: u32 = 0;
    let mut latest_score: u32 = 0;
    for i in 0..MAX {
        if present[i] {
            assert(entry_ids[i] != 0, "an entry needs an identity");
            assert(entry_time[i] >= window_start, "entry before the window");
            assert(entry_time[i] <= window_end, "entry after the window");
            assert((entry_kind[i] >= 1) & (entry_kind[i] <= MAX_KIND), "entry kind is outside the declared kind space");
            leaves[i] = leaf(entry_ids[i], entry_kind[i], entry_severity[i], entry_time[i], entry_value[i]);
            if (entry_kind[i] == 4) & (entry_ids[i] == domain) {
                assert((entry_severity[i] as u32) <= MAX_SCORE, "a proficiency score is 0..100");
                if !found {
                    found = true;
                    latest_time = entry_time[i];
                    latest_score = entry_severity[i] as u32;
                } else {
                    if entry_time[i] > latest_time {
                        latest_time = entry_time[i];
                        latest_score = entry_severity[i] as u32;
                    }
                }
            }
        }
    }
    assert(found, "no assessment of this domain in the window");
    assert(latest_score >= min_proficiency, "the latest assessment of this domain is below the stated score");
    let mut root: Field = log_issuer;
    for i in 0..MAX {
        root = p2(root, leaves[i], 0, 0);
    }
    root
}
