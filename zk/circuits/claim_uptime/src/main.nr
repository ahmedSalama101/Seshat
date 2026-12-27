// "My uptime is at least U percent", proved against the monitor's signed commitment
// (claim:uptime-gte-U, the signed form).
//
// The attested value is uptime in whole percent over the monitor's window. The monitor is the issuer: a
// claim about uptime that the agent attested itself would be the agent grading its own availability.
use signed_claim::{check_attestation, DEPTH};

global CLAIM_UPTIME: Field = 4;

fn main(
    root: pub Field,
    monitor: pub Field,
    subject: pub Field,
    min_uptime: pub u32,
    now: pub u32,
    value: Field,
    issued_at: u32,
    valid_until: u32,
    salt: Field,
    path: [Field; DEPTH],
    index: u32,
) {
    check_attestation(root, subject, monitor, CLAIM_UPTIME, value, issued_at, valid_until, salt, path, index, now, CLAIM_UPTIME);
    assert((value as u32) <= 100, "uptime is a percentage");
    assert(value as u32 >= min_uptime, "the attested uptime is below the stated percentage");
}
