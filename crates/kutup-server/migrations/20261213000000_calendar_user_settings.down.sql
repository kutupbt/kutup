ALTER TABLE calendar_members DROP COLUMN default_duration;
ALTER TABLE calendar_account_settings
    DROP COLUMN ask_zone,
    DROP COLUMN default_calendar_id,
    DROP COLUMN default_view,
    DROP COLUMN week_numbers,
    DROP COLUMN hour12,
    DROP COLUMN week_start;
DELETE FROM calendar_account_settings WHERE zone IS NULL;
ALTER TABLE calendar_account_settings ALTER COLUMN zone SET NOT NULL;
