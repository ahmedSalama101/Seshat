// The shared half of every issuer-signed claim (claim:domain-proficiency-gte, active-guild-member,
// gratis-tier-gte, uptime-gte-U, human-verified).
//
// An issuer publishes a commitment - a Poseidon2 Merkle root over the attestations it has made - and
// signs that root once. A holder proves membership of its own attestation in that tree and states what
// the attestation says, without revealing the rest of the issuer's book. The verifier pins the root the
// same way it already pins a log root: a proof about a root nobody published proves nothing.
//
// The leaf carries seven lanes, hashed in two permutations:
//
//   inner = p2(subject, issuer, claim, value)
//   leaf  = p2(inner, issued_at, valid_until, salt)
//
// `claim` is the claim kind, `value` is the number the claim is about (a score, a tier index, a flag, a
// percentage), `valid_until` is when the attestation stops counting, and `salt` keeps two attestations
// with the same fields from hashing the same. A tree of depth 8 holds 256 attestations; the issuer
// publishes a root per epoch, so a book that outgrows one tree gets another.
use std::hash::poseidon2_permutation;

/// Depth of the tree, so a tree holds 2^DEPTH attestations.
pub global DEPTH: u32 = 8;

pub fn p2(a: Field, b: Field, c: Field, d: Field) -> Field {
    poseidon2_permutation([a, b, c, d])[0]
}

/// The leaf an attestation commits to.
pub fn leaf(
    subject: Field,
    issuer: Field,
    claim: Field,
    value: Field,
    issued_at: u32,
    valid_until: u32,
    salt: Field,
) -> Field {
    let inner = p2(subject, issuer, claim, value);
    p2(inner, issued_at as Field, valid_until as Field, salt)
}

/// Walk a Merkle path from a leaf to the root.
///
/// `index` is the leaf's position, and its bits say whether the running hash is the left or the right
/// child at each level. A path that does not lead to `root` produces a different value, and the caller
/// asserts equality - this function returns what it computes rather than checking, so a caller can use
/// the mismatch in its own message.
pub fn merkle_root(start: Field, path: [Field; DEPTH], index: u32) -> Field {
    let mut node = start;
    for level in 0..DEPTH {
        let bit = (index >> level) & 1;
        if bit == 0 {
            node = p2(node, path[level], 0, 0);
        } else {
            node = p2(path[level], node, 0, 0);
        }
    }
    node
}

/// The checks every signed claim makes before its own predicate: the path leads to the pinned root, the
/// attestation is about this subject and this issuer, it is the right claim kind, and it has not expired.
pub fn check_attestation(
    root: Field,
    subject: Field,
    issuer: Field,
    claim: Field,
    value: Field,
    issued_at: u32,
    valid_until: u32,
    salt: Field,
    path: [Field; DEPTH],
    index: u32,
    now: u32,
    expected_claim: Field,
) {
    assert(claim == expected_claim, "the attestation is for a different claim");
    assert(issued_at <= valid_until, "an attestation expires before it is issued");
    assert(now <= valid_until, "the attestation has expired");
    let computed = merkle_root(leaf(subject, issuer, claim, value, issued_at, valid_until, salt), path, index);
    assert(computed == root, "the attestation is not in the tree this verifier pinned");
}
