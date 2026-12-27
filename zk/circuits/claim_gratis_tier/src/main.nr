// "My GRATIS tier is at least T", proved against the issuer's signed commitment
// (claim:gratis-tier-gte, the signed form).
//
// The attested value is the tier as an index, 0 for T0 through 3 for T3. The thresholds between tiers are
// the issuer's: this circuit compares indices, so it does not invent a score-to-tier mapping the papers
// do not give.
use signed_claim::{check_attestation, DEPTH};

global CLAIM_GRATIS_TIER: Field = 3;

fn main(
    root: pub Field,
    issuer: pub Field,
    subject: pub Field,
    min_tier: pub u32,
    now: pub u32,
    value: Field,
    issued_at: u32,
    valid_until: u32,
    salt: Field,
    path: [Field; DEPTH],
    index: u32,
) {
    check_attestation(root, subject, issuer, CLAIM_GRATIS_TIER, value, issued_at, valid_until, salt, path, index, now, CLAIM_GRATIS_TIER);
    assert(value as u32 >= min_tier, "the attested tier is below the stated tier");
}
