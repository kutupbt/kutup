-- Holiday calendars (Proton's "Add holiday calendar"; docs/plans/calendar.md,
-- D-4): a directory the administrator edits, each entry a public .ics feed
-- that a person adds as a calendar from a URL (E5a: the server fetches and
-- refreshes it). Seeded with Google's public holiday calendars; any other
-- source can replace them.
CREATE TABLE calendar_holiday_sources (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    -- ISO 3166-1 alpha-2, upper case.
    country text NOT NULL CHECK (country ~ '^[A-Z]{2}$'),
    -- The language its names are in (a BCP 47 primary tag).
    language text NOT NULL CHECK (language ~ '^[a-z]{2,3}$'),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    url text NOT NULL CHECK (char_length(url) BETWEEN 9 AND 2048),
    position integer NOT NULL,
    UNIQUE (country, language)
);

INSERT INTO calendar_holiday_sources (country, language, name, url, position) VALUES
    ('TR', 'tr', 'Türkiye''deki tatiller', 'https://calendar.google.com/calendar/ical/tr.turkish%23holiday%40group.v.calendar.google.com/public/basic.ics', 0),
    ('TR', 'en', 'Holidays in Türkiye', 'https://calendar.google.com/calendar/ical/en.turkish%23holiday%40group.v.calendar.google.com/public/basic.ics', 1),
    ('US', 'en', 'Holidays in the United States', 'https://calendar.google.com/calendar/ical/en.usa%23holiday%40group.v.calendar.google.com/public/basic.ics', 2),
    ('GB', 'en', 'Holidays in the United Kingdom', 'https://calendar.google.com/calendar/ical/en.uk%23holiday%40group.v.calendar.google.com/public/basic.ics', 3),
    ('DE', 'de', 'Feiertage in Deutschland', 'https://calendar.google.com/calendar/ical/de.german%23holiday%40group.v.calendar.google.com/public/basic.ics', 4),
    ('DE', 'en', 'Holidays in Germany', 'https://calendar.google.com/calendar/ical/en.german%23holiday%40group.v.calendar.google.com/public/basic.ics', 5),
    ('FR', 'fr', 'Jours fériés en France', 'https://calendar.google.com/calendar/ical/fr.french%23holiday%40group.v.calendar.google.com/public/basic.ics', 6),
    ('FR', 'en', 'Holidays in France', 'https://calendar.google.com/calendar/ical/en.french%23holiday%40group.v.calendar.google.com/public/basic.ics', 7),
    ('IT', 'it', 'Festività in Italia', 'https://calendar.google.com/calendar/ical/it.italian%23holiday%40group.v.calendar.google.com/public/basic.ics', 8),
    ('ES', 'es', 'Festivos en España', 'https://calendar.google.com/calendar/ical/es.spain%23holiday%40group.v.calendar.google.com/public/basic.ics', 9),
    ('NL', 'nl', 'Feestdagen in Nederland', 'https://calendar.google.com/calendar/ical/nl.dutch%23holiday%40group.v.calendar.google.com/public/basic.ics', 10),
    ('JP', 'ja', '日本の祝日', 'https://calendar.google.com/calendar/ical/ja.japanese%23holiday%40group.v.calendar.google.com/public/basic.ics', 11),
    ('JP', 'en', 'Holidays in Japan', 'https://calendar.google.com/calendar/ical/en.japanese%23holiday%40group.v.calendar.google.com/public/basic.ics', 12),
    ('CA', 'en', 'Holidays in Canada', 'https://calendar.google.com/calendar/ical/en.canadian%23holiday%40group.v.calendar.google.com/public/basic.ics', 13),
    ('AU', 'en', 'Holidays in Australia', 'https://calendar.google.com/calendar/ical/en.australian%23holiday%40group.v.calendar.google.com/public/basic.ics', 14),
    ('IN', 'en', 'Holidays in India', 'https://calendar.google.com/calendar/ical/en.indian%23holiday%40group.v.calendar.google.com/public/basic.ics', 15);
