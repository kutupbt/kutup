-- One PIN for the account (docs/plans/account-pin.md): Pass's PIN moves to
-- the account, used by Pass's lock and Photos' Hidden. The rows and their
-- hashes stay, so nobody sets a PIN again; misses still count per sign-in,
-- now across apps.
ALTER TABLE pass_pins RENAME TO account_pins;
ALTER TABLE pass_pin_failures RENAME TO account_pin_failures;
