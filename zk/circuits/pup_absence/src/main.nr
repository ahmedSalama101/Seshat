// "This entropy source is absent from this register" (KRS-006 §5.3, R-063, SPEC §12.60).
//
// The private inputs are the entropy, the salt, and the two neighbours that bracket the position the
// commitment would occupy, each with its path to the root. The public inputs are the register's root, its
// size, the nullifier the registry records, and the hash of the device key the claim is about.
//
// The device key hash is public because it is the join: a verifier compares it with the hash in the device
// binding credential it was given, and the leaf commits to it in its fourth lane. Without it the proof would
// say "this entropy is new" and the credential "this device is mine", which are two statements that can be
// made about two different pairs. Nothing about the entropy is disclosed: the verifier learns
// that some value sorts between two leaves it can check are in the tree, and that the nullifier it holds
// belongs to that value.
//
// What this does not prove: that the register's leaves are sorted. Bracketing is sound against a register
// whose published set is sorted ascending, and the sort order is auditable by anyone holding the leaves. A
// register that published an unsorted tree could show a leaf absent that is in it, and no proof over the tree
// would catch that, because the root is the register's own claim about its contents.
use std::hash::poseidon2_permutation;

/// Slots in the register's tree. A register with more commitments proves against a narrower one, never a
/// truncated tree, and the size is public so a verifier knows which register it is checking.
global DEPTH: u32 = 8;

/// `seshat/pup/commitment/v1` as its ASCII bytes read big endian.
global TAG_COMMITMENT: Field = 0x7365736861742f7075702f636f6d6d69746d656e742f7631;

/// `seshat/pup/nullifier/v1` as its ASCII bytes read big endian.
global TAG_NULLIFIER: Field = 0x7365736861742f7075702f6e756c6c69666965722f7631;

/// One Poseidon2 permutation over a four-wide state, first lane as the digest. The same function the
/// protocol package computes in `src/poseidon2.ts`, which is checked against values this circuit produced.
fn p2(a: Field, b: Field, c: Field, d: Field) -> Field {
    poseidon2_permutation([a, b, c, d])[0]
}

/// Whether `a` sorts before `b`, byte by byte on the big-endian representation.
///
/// Noir refuses `<` on field elements, and the register's order is the order of the thirty-two byte hex
/// strings it publishes, so the comparison is made on those bytes: the first byte that differs decides. Doing
/// it this way rather than on a numeric decomposition keeps the circuit's order identical to the order the
/// register sorts by, which is what bracketing relies on.
fn lt(a: Field, b: Field) -> bool {
    let x: [u8; 32] = a.to_be_bytes();
    let y: [u8; 32] = b.to_be_bytes();
    let mut decision = false;
    let mut decided = false;
    for i in 0..32 {
        if !decided {
            if x[i] != y[i] {
                decided = true;
                decision = x[i] < y[i];
            }
        }
    }
    decision
}

/// Fold a leaf up its path. The index's low bit says which side the leaf is on, so a prover cannot pick the
/// order that happens to reach the root.

/// The empty tree's root at this depth, as `src/pup.ts` publishes it (`PUP_EMPTY_ROOT`). A register that has
/// admitted nobody has exactly this root, so a proof that claims `size = 0` is checked against a constant rather
/// than against a number the prover supplies.
global EMPTY_ROOT: Field = 1705427700482890915227531262985113117291330448476039650484166891425710420408;

// ---------------------------------------------------------------------------------------------------------------
// SHA3-256, because the DID is a sha3-256 digest and the circuit has to be able to recompute it.
//
// `did:seshat:<64 hex>` is `sha3-256(entropy)` and nothing else (src/didseshat.ts). Without computing it here, a
// prover could prove that *some* entropy is absent and present a passport claiming any DID at all: the statement
// would be true about a source the claimant never had. nargo 1.1.0's standard library has no sha3 (checked by
// compiling against `std::hash::sha3_256`), so the permutation is written out below and checked against vectors
// from node's `crypto` in `test/pup-circuit-sha3.test.ts`, over several sources and with a changed half refused, and
// that test also holds this circuit's refusal of any length other than the thirty-two bytes it signs.
// ---------------------------------------------------------------------------------------------------------------

global RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

global ROT: [u32; 25] = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
];

global PI: [u32; 25] = [
    0, 10, 20, 5, 15,
    16, 1, 11, 21, 6,
    7, 17, 2, 12, 22,
    23, 8, 18, 3, 13,
    14, 24, 9, 19, 4,
];

fn rotl(x: u64, n: u64) -> u64 {
    if n == 0 {
        x
    } else {
        (x << n) | (x >> (64 - n))
    }
}

fn keccak_f(a: [u64; 25]) -> [u64; 25] {
    let mut st = a;
    for round in 0..24 {
        let mut c: [u64; 5] = [0; 5];
        for x in 0..5 {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        let mut d: [u64; 5] = [0; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1 as u64);
        }
        for y in 0..5 {
            for x in 0..5 {
                st[x + 5 * y] = st[x + 5 * y] ^ d[x];
            }
        }
        let mut b: [u64; 25] = [0; 25];
        for i in 0..25 {
            b[PI[i]] = rotl(st[i], ROT[i] as u64);
        }
        for y in 0..5 {
            for x in 0..5 {
                st[x + 5 * y] = b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        st[0] = st[0] ^ RC[round];
    }
    st
}

/// SHA3-256 of the first `len` bytes of the source, for a source of at most thirty-two bytes: one block at the
/// 136-byte rate, `0x06` where the message ends and `0x80` in the last byte, which is the padding SHA3-256 uses.
fn sha3_256_of_entropy(input: [u8; 32], len: u32) -> [u8; 32] {
    let mut lanes: [u64; 25] = [0; 25];
    // Bytes the message occupies, then the two padding bytes. Every other byte of the block is zero, and the
    // lanes past the second are zero except for the last byte of the block.
    for i in 0..17 {
        let mut lane: u64 = 0;
        for j in 0..8 {
            let index = i * 8 + j;
            let shift = (8 * j) as u64;
            if index < len {
                lane = lane | ((input[index] as u64) << shift);
            } else if index == len {
                lane = lane | (0x06 as u64 << shift);
            } else if index == 135 {
                lane = lane | (0x80 as u64 << shift);
            }
        }
        lanes[i] = lane;
    }
    let out = keccak_f(lanes);
    let mut digest: [u8; 32] = [0; 32];
    for i in 0..4 {
        for j in 0..8 {
            digest[i * 8 + j] = ((out[i] >> ((8 * j) as u64)) & 0xff) as u8;
        }
    }
    digest
}

/// The digest as two field elements: the first sixteen bytes and the last sixteen, each read big-endian. A
/// 256-bit digest does not fit in one field element, and splitting it this way keeps every byte of it checked.
fn digest_halves(digest: [u8; 32]) -> (Field, Field) {
    let mut hi: Field = 0;
    let mut lo: Field = 0;
    for i in 0..16 {
        hi = hi * 256 + (digest[i] as Field);
        lo = lo * 256 + (digest[i + 16] as Field);
    }
    (hi, lo)
}

/// `fieldOfBytes` from `src/poseidon2.ts`, for exactly thirty-two bytes: a source longer than thirty-one bytes is
/// folded in 31-byte chunks, and this is that fold for the two chunks a 32-byte source has. The commitment the
/// register holds is built from this value, so the circuit has to build the same one.
fn entropy_field_of(entropy: [u8; 32], len: u32) -> Field {
    let mut first: Field = 0;
    for i in 0..31 {
        first = first * 256 + (entropy[i] as Field);
    }
    let mut second: Field = 0;
    second = second * 256 + (entropy[31] as Field);
    // `fieldOfBytes` folds a source longer than thirty-one bytes in 31-byte chunks and takes a shorter one whole.
    if len <= 31 {
        first
    } else {
        let state = p2(0, first, 31, 0);
        p2(state, second, 1, 1)
    }
}

fn included(leaf: Field, index: u32, path: [Field; DEPTH], root: Field) -> bool {
    let mut node = leaf;
    let mut position = index;
    for i in 0..DEPTH {
        if position % 2 == 1 {
            node = p2(path[i], node, 0, 0);
        } else {
            node = p2(node, path[i], 0, 0);
        }
        position = position / 2;
    }
    node == root
}

fn main(
    entropy: [u8; 32],
    entropy_len: u32,
    salt: Field,
    left: Field,
    left_index: u32,
    left_path: [Field; DEPTH],
    left_present: bool,
    right: Field,
    right_index: u32,
    right_path: [Field; DEPTH],
    right_present: bool,
    root: pub Field,
    size: pub u32,
    nullifier: pub Field,
    device_key_hash: pub Field,
    did_hi: pub Field,
    did_lo: pub Field,
    commitment: pub Field,
) {
    // The commitment is built here, from the entropy and the device key, so the bracketing is about this pair
    // and not about a value the prover chose separately from the nullifier it presents.
    assert(entropy_len > 0, "an entropy source is a non-empty byte string");
    // `didFromEntropy` refuses a source shorter than thirty-two bytes, and this circuit hashes one block, so the
    // statement it signs is about a thirty-two byte source exactly.
    assert(entropy_len == 32, "this circuit signs a thirty-two byte source");
    let entropy_value = entropy_field_of(entropy, entropy_len);
    let computed_commitment = p2(TAG_COMMITMENT, entropy_value, salt, device_key_hash);
    // The commitment is public because it is what the registry records: a proof that some commitment is absent is
    // useless to a registry that has to store one it cannot check against the proof.
    assert(computed_commitment == commitment, "the commitment is not this entropy and device's");

    // The nullifier is a second function of the same entropy, under its own tag. Bound inside the circuit
    // rather than by convention outside it: a prover that presented a nullifier from a different source would
    // register one DID and answer for another.
    assert(nullifier == p2(TAG_NULLIFIER, entropy_value, 0, 0), "the nullifier is not this entropy's");

    // The DID is sha3-256 of the same bytes, and the halves are public so the registry compares them with the DID
    // the passport claims. This is the assertion the gate was missing: without it the proof is about a source the
    // claimant may never have had, and a squatter's fresh entropy would take a DID it does not own.
    let (did_computed_hi, did_computed_lo) = digest_halves(sha3_256_of_entropy(entropy, entropy_len));
    assert(did_computed_hi == did_hi, "the DID's first half is not the hash of this entropy");
    assert(did_computed_lo == did_lo, "the DID's second half is not the hash of this entropy");

    assert(size <= 256, "this tree holds at most 256 commitments");
    // An empty register is the one case with no neighbours to bracket with. It is a real statement - "this source is
    // absent from a register that holds nothing" - and it is accepted only as itself: no neighbours, and the root
    // the verifier is given has to be the empty tree's own root, which is a constant here rather than a number the
    // prover supplies. The DID binding above is proved in this branch too, which is what keeps the first
    // registration at a new registry from being the one that skips it.
    if size == 0 {
        assert(!left_present, "an empty register has no left neighbour");
        assert(!right_present, "an empty register has no right neighbour");
        assert(root == EMPTY_ROOT, "a register that holds nothing has the empty tree's root");
    } else {
        assert(left_present | right_present, "a proof with no neighbour at all is a claim about an empty register");
    }

    if left_present {
        assert(left_index < size, "the left neighbour is outside the register");
        assert(included(left, left_index, left_path, root), "the left neighbour is not in this tree");
        assert(lt(left, commitment), "the commitment does not sort above its left neighbour");
    }
    if right_present {
        assert(right_index < size, "the right neighbour is outside the register");
        assert(included(right, right_index, right_path, root), "the right neighbour is not in this tree");
        assert(lt(commitment, right), "the commitment does not sort below its right neighbour");
    }
    if left_present & right_present {
        assert(right_index == left_index + 1, "the neighbours are not adjacent, so something could sit between them");
    }
    // One-sided means the commitment sorts outside the register's range: below the first leaf, or above the last.
    // Ordering alone is not enough. A commitment that is in the register sorts above some earlier leaf too, so
    // without these two rules any leaf with a lower-indexed sibling could be handed over as the left neighbour and
    // the value it brackets called absent - which is the forgery `verifyAbsence` in the protocol package refuses
    // with the same two rules (adversarial review F1).
    if left_present & !right_present {
        assert(left_index == size - 1, "a commitment above the register sorts after the last leaf, not after some leaf");
    }
    if right_present & !left_present {
        assert(right_index == 0, "a commitment below the register sorts before the first leaf, not before some leaf");
    }
}
