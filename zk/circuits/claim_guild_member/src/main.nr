// "I am an active member of a guild", proved against the guild's signed commitment
// (claim:active-guild-member, the signed form).
//
// Public: the guild's root, the guild, the subject and the instant the verifier is asking at. Private:
// the attestation and its Merkle path. The attested value is 1 for an active membership and 0 for a
// lapsed one, so a lapsed member cannot prove the claim even though the attestation is genuine.
use signed_claim::{check_attestation, DEPTH};

global CLAIM_GUILD_MEMBER: Field = 2;

fn main(
    root: pub Field,
    guild: pub Field,
    subject: pub Field,
    now: pub u32,
    value: Field,
    issued_at: u32,
    valid_until: u32,
    salt: Field,
    path: [Field; DEPTH],
    index: u32,
) {
    check_attestation(root, subject, guild, CLAIM_GUILD_MEMBER, value, issued_at, valid_until, salt, path, index, now, CLAIM_GUILD_MEMBER);
    assert(value == 1, "the attestation does not say the membership is active");
}
