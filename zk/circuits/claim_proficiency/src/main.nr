// "My proficiency in a domain is at least X", proved against an issuer's signed commitment
// (claim:domain-proficiency-gte, the signed form).
//
// Public: the issuer's root, the issuer, the subject, the claim kind, the score X and the instant the
// verifier is asking at. Private: the attestation and its Merkle path.
use signed_claim::{check_attestation, DEPTH};

global CLAIM_DOMAIN_PROFICIENCY: Field = 1;

fn main(
    root: pub Field,
    issuer: pub Field,
    subject: pub Field,
    min_score: pub u32,
    now: pub u32,
    value: Field,
    issued_at: u32,
    valid_until: u32,
    salt: Field,
    path: [Field; DEPTH],
    index: u32,
) {
    check_attestation(root, subject, issuer, CLAIM_DOMAIN_PROFICIENCY, value, issued_at, valid_until, salt, path, index, now, CLAIM_DOMAIN_PROFICIENCY);
    assert(value as u32 >= min_score, "the attested proficiency is below the stated score");
}
