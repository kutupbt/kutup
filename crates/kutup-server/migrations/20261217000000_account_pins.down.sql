DELETE FROM auth_grants WHERE purpose = 'pin';
ALTER TABLE auth_grants DROP CONSTRAINT auth_grants_purpose_check;
ALTER TABLE auth_grants ADD CONSTRAINT auth_grants_purpose_check CHECK (purpose = ANY (ARRAY[
    'pass', 'passwordChange', 'totp', 'adminReset', 'recovery', 'rotate', 'rename', 'close', 'keep',
    'masterKeyRotation']));
ALTER TABLE account_pin_failures RENAME TO pass_pin_failures;
ALTER TABLE account_pins RENAME TO pass_pins;
