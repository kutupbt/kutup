-- Calendar's settings on the account (docs/plans/calendar.md, E2 §7):
-- Proton's calendar user settings, the same on every device. The zone may
-- now be cleared without dropping the other settings.
ALTER TABLE calendar_account_settings ALTER COLUMN zone DROP NOT NULL;
ALTER TABLE calendar_account_settings
    -- 0 Sunday … 6 Saturday; null: the locale's.
    ADD COLUMN week_start smallint CHECK (week_start BETWEEN 0 AND 6),
    -- null: the locale's clock.
    ADD COLUMN hour12 boolean,
    ADD COLUMN week_numbers boolean NOT NULL DEFAULT false,
    ADD COLUMN default_view text CHECK (default_view IN ('day', 'week', 'month')),
    -- New events go here (null: the first calendar written to).
    ADD COLUMN default_calendar_id uuid REFERENCES calendars (id) ON DELETE SET NULL,
    -- Ask to update the zone when the device's changes (Proton's
    -- AutoDetectPrimaryTimezone).
    ADD COLUMN ask_zone boolean NOT NULL DEFAULT true;

-- A new event's length, per member and calendar (Proton's
-- DefaultEventDuration: 30, 60, 90 or 120 minutes).
ALTER TABLE calendar_members ADD COLUMN default_duration smallint NOT NULL DEFAULT 30
    CHECK (default_duration IN (30, 60, 90, 120));
