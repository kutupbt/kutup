-- A second zone beside the hours in the day and week views (Proton's
-- DisplaySecondaryTimezone and SecondaryTimezone; docs/plans/calendar.md,
-- E2 §7): the zone is kept while it is hidden.
ALTER TABLE calendar_account_settings
    ADD COLUMN secondary_zone text,
    ADD COLUMN show_secondary boolean NOT NULL DEFAULT false;
