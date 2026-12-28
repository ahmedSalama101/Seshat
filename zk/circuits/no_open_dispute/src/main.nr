// "I have no open dispute" (claim:no-open-dispute).
//
// The private input is the window's entries; the public inputs are the statement: which log and which
// window. The public output is the log root, so the verifier can check the proof is about the log it
// asked about and not one the prover assembled.
//
// A dispute opened is entry kind 7 and the same dispute closed is entry kind 8, both with the dispute's
// id. "No open dispute" is therefore a set statement rather than a count: every opened dispute in the
// window has a matching close. A window with no disputes at all satisfies it, and so does a dispute
// opened before the window and still open: the circuit reads the disputes opened inside the window, so an
// older one is outside the statement rather than reported as closed. SPEC §12.19 says so in the table's
// "what it does not say" column.
use std::hash::poseidon2_permutation;

global MAX: u32 = 16;
global MAX_KIND: u8 = 8;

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
) -> pub Field {
    let mut leaves: [Field; MAX] = [0; MAX];
    for i in 0..MAX {
        if present[i] {
            assert(entry_ids[i] != 0, "an entry needs an identity");
            assert(entry_time[i] >= window_start, "entry before the window");
            assert(entry_time[i] <= window_end, "entry after the window");
            assert((entry_kind[i] >= 1) & (entry_kind[i] <= MAX_KIND), "entry kind is outside the declared kind space");
            leaves[i] = leaf(entry_ids[i], entry_kind[i], entry_severity[i], entry_time[i], entry_value[i]);
        }
    }
    // Every opened dispute has a close with the same id.
    for i in 0..MAX {
        if present[i] & (entry_kind[i] == 7) {
            let mut closed: bool = false;
            for j in 0..MAX {
                if present[j] & (entry_kind[j] == 8) & (entry_ids[j] == entry_ids[i]) {
                    closed = true;
                }
            }
            assert(closed, "a dispute in this window is still open");
        }
    }
    let mut root: Field = log_issuer;
    for i in 0..MAX {
        root = p2(root, leaves[i], 0, 0);
    }
    root
}
