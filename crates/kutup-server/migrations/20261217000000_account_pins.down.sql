DELETE FROM opaque_login_states WHERE grant_for = 'pin';
ALTER TABLE opaque_login_states DROP CONSTRAINT opaque_login_states_grant_for_check;
ALTER TABLE opaque_login_states ADD CONSTRAINT opaque_login_states_grant_for_check CHECK (grant_for = ANY (ARRAY[
    'pass', 'passwordChange', 'totp', 'adminReset', 'verify', 'rename', 'close', 'masterKeyRotation']));
DELETE FROM auth_grants WHERE purpose = 'pin';
ALTER TABLE auth_grants DROP CONSTRAINT auth_grants_purpose_check;
ALTER TABLE auth_grants ADD CONSTRAINT auth_grants_purpose_check CHECK (purpose = ANY (ARRAY[
    'pass', 'passwordChange', 'totp', 'adminReset', 'recovery', 'rotate', 'rename', 'close', 'keep',
    'masterKeyRotation']));
ALTER TABLE account_pin_failures RENAME TO pass_pin_failures;
ALTER TABLE account_pins RENAME TO pass_pins;
