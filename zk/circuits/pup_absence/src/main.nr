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
    entropy: Field,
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
) {
    // The commitment is built here, from the entropy and the device key, so the bracketing is about this pair
    // and not about a value the prover chose separately from the nullifier it presents.
    let commitment = p2(TAG_COMMITMENT, entropy, salt, device_key_hash);

    // The nullifier is a second function of the same entropy, under its own tag. Bound inside the circuit
    // rather than by convention outside it: a prover that presented a nullifier from a different source would
    // register one DID and answer for another.
    assert(nullifier == p2(TAG_NULLIFIER, entropy, 0, 0), "the nullifier is not this entropy's");

    assert(size > 0, "an empty register is not evidence of absence");
    assert(size <= 256, "this tree holds at most 256 commitments");
    assert(left_present | right_present, "a proof with no neighbour at all is a claim about an empty register");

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
