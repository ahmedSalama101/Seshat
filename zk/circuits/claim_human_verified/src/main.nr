// "A person verified the human behind this agent", proved against the verifier's signed commitment
// (claim:human-verified, the signed form).
//
// The attested value is 1 when the verification is current and 0 when it lapsed or was withdrawn. The
// issuer is the identity provider that ran it; the circuit proves the attestation is that issuer's and
// is current, and says nothing about how the verification was done, which is the issuer's business.
use signed_claim::{check_attestation, DEPTH};

global CLAIM_HUMAN_VERIFIED: Field = 5;

fn main(
    root: pub Field,
    provider: pub Field,
    subject: pub Field,
    now: pub u32,
    value: Field,
    issued_at: u32,
    valid_until: u32,
    salt: Field,
    path: [Field; DEPTH],
    index: u32,
) {
    check_attestation(root, subject, provider, CLAIM_HUMAN_VERIFIED, value, issued_at, valid_until, salt, path, index, now, CLAIM_HUMAN_VERIFIED);
    assert(value == 1, "the attestation does not say the verification is current");
}
