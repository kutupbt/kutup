-- A Kutup meeting added to events when their first guest is (Proton's
-- AutoAddConferenceLink; docs/plans/calendar.md, "Meetings added with
-- guests"): `notify` adds it and says so once, with "Turn off auto-add";
-- `on` adds it quietly; `off` never.
ALTER TABLE calendar_account_settings
    ADD COLUMN auto_meeting text NOT NULL DEFAULT 'notify'
    CHECK (auto_meeting IN ('notify', 'on', 'off'));
