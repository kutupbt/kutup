-- One PIN for the account (docs/plans/account-pin.md): Pass's PIN moves to
-- the account, used by Pass's lock and Photos' Hidden. The rows and their
-- hashes stay, so nobody sets a PIN again; misses still count per sign-in,
-- now across apps.
ALTER TABLE pass_pins RENAME TO account_pins;
ALTER TABLE pass_pin_failures RENAME TO account_pin_failures;

-- The grant that sets the PIN is now `pin` (it was `pass`): the purpose
-- list follows. Unused `pass` grants are one-time and short-lived; they go.
DELETE FROM auth_grants WHERE purpose = 'pass';
ALTER TABLE auth_grants DROP CONSTRAINT auth_grants_purpose_check;
ALTER TABLE auth_grants ADD CONSTRAINT auth_grants_purpose_check CHECK (purpose = ANY (ARRAY[
    'pin', 'passwordChange', 'totp', 'adminReset', 'recovery', 'rotate', 'rename', 'close', 'keep',
    'masterKeyRotation']));

-- A password check started for the grant names its purpose too; unfinished
-- `pass` checks are short-lived and go with it.
DELETE FROM opaque_login_states WHERE grant_for = 'pass';
ALTER TABLE opaque_login_states DROP CONSTRAINT opaque_login_states_grant_for_check;
ALTER TABLE opaque_login_states ADD CONSTRAINT opaque_login_states_grant_for_check CHECK (grant_for = ANY (ARRAY[
    'pin', 'passwordChange', 'totp', 'adminReset', 'verify', 'rename', 'close', 'masterKeyRotation']));
