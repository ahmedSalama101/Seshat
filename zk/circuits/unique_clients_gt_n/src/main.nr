// "I have served more than N distinct clients" (claim:unique-clients-gt-N).
//
// The private input is the window's entries; the public inputs are the statement: which log, which
// window, and the threshold N. The public output is the log root, so the verifier can check the proof is
// about the log it asked about and not one the prover assembled.
//
// A served client is its own entry kind (6), and the entry's id is the client: the value lane carries
// amounts, and a client's identity does not fit in the eight-bit severity lane. Distinctness is asserted
// pairwise, because one client recorded sixteen times is one client.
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
    min_clients: pub u32,
) -> pub Field {
    let mut count: u32 = 0;
    let mut leaves: [Field; MAX] = [0; MAX];
    for i in 0..MAX {
        if present[i] {
            assert(entry_ids[i] != 0, "an entry needs an identity");
            assert(entry_time[i] >= window_start, "entry before the window");
            assert(entry_time[i] <= window_end, "entry after the window");
            assert((entry_kind[i] >= 1) & (entry_kind[i] <= MAX_KIND), "entry kind is outside the declared kind space");
            leaves[i] = leaf(entry_ids[i], entry_kind[i], entry_severity[i], entry_time[i], entry_value[i]);
            if entry_kind[i] == 6 {
                count += 1;
            }
        }
    }
    // One client counted once.
    for i in 0..MAX {
        for j in 0..MAX {
            if (i < j) & present[i] & present[j] & (entry_kind[i] == 6) & (entry_kind[j] == 6) {
                assert(entry_ids[i] != entry_ids[j], "the same client is counted twice");
            }
        }
    }
    assert(count > min_clients, "not enough distinct clients in the window");
    let mut root: Field = log_issuer;
    for i in 0..MAX {
        root = p2(root, leaves[i], 0, 0);
    }
    root
}
