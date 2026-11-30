# 24. The mail gate's DNS kept serving a zone's first version

Found 2026-11-28 from a master CI failure of the mail gate (run 46133233046,
merge `4490338e1`): `custom_domains` in `mail_inbound_live.rs` stopped at
"the DKIM key never became active" after its 120-second wait. Fixed on
`fix/mail-zone-serial`.

## Cause

The custom-domain tests publish DNS by writing zone files that the gate's
CoreDNS (`tests/mail/Corefile`, `auto` with `reload 1s`) rereads. CoreDNS
loads a zone file again only when its SOA serial changes, and every writer used
the clock's current second as the serial:

- `write_zone` in `crates/kutup-server/tests/mail_inbound_live.rs`;
- `writeZone` in `tests/e2e/specs/116-mail-custom-domains.spec.ts`;
- `write_zone` in `scripts/test-mail-domains-browser.sh`.

`custom_domains` writes the server's zone twice in a row: first the SPF
record, then SPF plus the DKIM TXT once the key exists. When the key already
existed, both writes landed in the same second with the same serial. CoreDNS
kept the first version, the DKIM TXT never resolved, and the key stayed
pending until the wait ran out. The same race can hide a record from spec
116's badge checks. That spec's 120-second wait failed once on master (run
45972712613, passed on re-run), which led to the `MAIL DIAGNOSTIC` line in
#462.

The server's DNS checks and DKIM rotation were not at fault: they read what
CoreDNS served.

## Fix

Each writer keeps the last serial it wrote and uses
`max(now, last + 1)`. Serials still follow the clock, and any second write
always gets a greater one, so CoreDNS reloads it within a second.
