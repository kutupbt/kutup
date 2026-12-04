//! Site settings (`site_settings`, key → text value) and the registry of the
//! whole-number ones. Every key is `<namespace>.<name>`, the namespace one of
//! [`NAMESPACES`] (docs/plans/w7-schema.md §7); rate limits are
//! `<app>.rate.<name>` (`crate::ratelimit::registry`). Settings are read by
//! key, so a stored row this server doesn't know (a newer server's, or a
//! fork's, under any namespace) is kept and ignored, never an error.

use sqlx::PgPool;

use crate::config::OutsideSending;

/// The namespaces a setting key starts with: the apps, the account, and the
/// server itself (checked by the tests over every key this server has).
#[cfg(test)]
pub const NAMESPACES: [&str; 8] = [
    "drive", "mail", "chat", "pass", "calendar", "photos", "account", "server",
];

/// Who may send mail outside Kutup (`off`, `admins`, `on`), set under
/// Administration → Mail sending; `MAIL_OUTSIDE_SENDING` only seeds it.
pub const MAIL_OUTSIDE_SENDING: &str = "mail.outside_sending";

/// Writes `initial` (from `MAIL_OUTSIDE_SENDING`) as the outside-sending
/// policy when none is stored yet: an existing deployment keeps what it had,
/// and the administrators' choice wins from then on.
pub async fn seed_mail_outside_sending(
    pool: &PgPool,
    initial: OutsideSending,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO site_settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING",
    )
    .bind(MAIL_OUTSIDE_SENDING)
    .bind(initial.as_str())
    .execute(pool)
    .await?;
    Ok(())
}

/// The outside-sending policy now: the stored one, else `fallback`. Read on
/// every check, so a change applies at once, without a restart.
pub async fn mail_outside_sending(
    pool: &PgPool,
    fallback: OutsideSending,
) -> Result<OutsideSending, sqlx::Error> {
    Ok(
        sqlx::query_scalar::<_, String>("SELECT value FROM site_settings WHERE key = $1")
            .bind(MAIL_OUTSIDE_SENDING)
            .fetch_optional(pool)
            .await?
            .and_then(|value| OutsideSending::from_setting(&value))
            .unwrap_or(fallback),
    )
}

pub const CHAT_MAILBOX_RETENTION_DAYS: &str = "chat.mailbox_retention_days";
pub const CHAT_MEDIA_DELIVERY_RETENTION_DAYS: &str = "chat.media_delivery_retention_days";
pub const MAX_CHAT_DELIVERY_RETENTION_DAYS: i64 = 3650;

pub fn validate_chat_delivery_retention_days(value: i64) -> Result<i64, &'static str> {
    if (0..=MAX_CHAT_DELIVERY_RETENTION_DAYS).contains(&value) {
        Ok(value)
    } else {
        Err("Chat delivery retention must be between 0 and 3650 days")
    }
}

/// Resolve an administrator override, falling back to validated environment
/// configuration. Zero consistently means that automatic expiry is disabled.
pub async fn chat_delivery_retention_days(
    pool: &PgPool,
    key: &str,
    fallback: i64,
) -> Result<i64, sqlx::Error> {
    let fallback = validate_chat_delivery_retention_days(fallback).unwrap_or_default();
    Ok(
        sqlx::query_scalar::<_, String>("SELECT value FROM site_settings WHERE key=$1")
            .bind(key)
            .fetch_optional(pool)
            .await?
            .and_then(|value| value.parse::<i64>().ok())
            .and_then(|value| validate_chat_delivery_retention_days(value).ok())
            .unwrap_or(fallback),
    )
}

/// How long a name an account left (a rename, a deletion) stays held before
/// anyone may take it, and how long its old address still receives
/// (docs/plans/username-renames.md, "Names over time"); administrators set
/// both, `NAME_HOLD_DAYS` and `OLD_ADDRESS_RECEIVE_DAYS` only seed them.
pub const NAME_HOLD_DAYS: &str = "account.name_hold_days";
pub const OLD_ADDRESS_RECEIVE_DAYS: &str = "account.old_address_receive_days";

/// Holds of 30 days to 10 years; receiving from 0 days to the hold.
pub fn validate_name_holds(hold: i64, receive: i64) -> Result<(i64, i64), &'static str> {
    if !(30..=3650).contains(&hold) {
        return Err("a name is held for 30 to 3650 days");
    }
    if !(0..=hold).contains(&receive) {
        return Err("an old address receives for 0 days up to the hold");
    }
    Ok((hold, receive))
}

/// The name holds now, `(hold days, receive days)`: the stored ones, else
/// the configured ones, else the defaults (180, 90).
pub async fn name_holds(
    pool: &PgPool,
    config: &crate::config::Config,
) -> Result<(i64, i64), sqlx::Error> {
    let read = |key: &'static str| async move {
        sqlx::query_scalar::<_, String>("SELECT value FROM site_settings WHERE key=$1")
            .bind(key)
            .fetch_optional(pool)
            .await
            .map(|v| v.and_then(|v| v.parse::<i64>().ok()))
    };
    let hold = read(NAME_HOLD_DAYS).await?.unwrap_or(config.name_hold_days);
    let receive = read(OLD_ADDRESS_RECEIVE_DAYS)
        .await?
        .unwrap_or(config.old_address_receive_days);
    Ok(validate_name_holds(hold, receive).unwrap_or((180, 90)))
}

/// Joins from a group link and requests to join (docs/plans/pairwise-groups.md,
/// slice 3), per minute per relay server and group, and per relay server in
/// all, set under Administration → Server settings; the
/// `RATE_LIMIT_CHAT_GROUP_LINK_JOINS_RELAY_*` variables only seed them.
pub const CHAT_GROUP_LINK_JOINS_PER_RELAY_GROUP: &str =
    "chat.group_link_joins_per_relay_group_per_min";
pub const CHAT_GROUP_LINK_JOINS_PER_RELAY: &str = "chat.group_link_joins_per_relay_per_min";
pub const MAX_LINK_JOINS_PER_MIN: i64 = 1_000_000;

pub fn validate_chat_group_link_joins(value: i64) -> Result<i64, &'static str> {
    if (1..=MAX_LINK_JOINS_PER_MIN).contains(&value) {
        Ok(value)
    } else {
        Err("link joins must be between 1 and 1000000 a minute")
    }
}

/// The link-join budgets now, `(per relay and group, per relay)`: the
/// stored ones, else the configured first values. Read on every join, so a
/// change applies at once.
pub async fn chat_group_link_joins(pool: &PgPool) -> Result<(i64, i64), sqlx::Error> {
    let (group_fallback, relay_fallback) = crate::ratelimit::chat_group_link_joins_defaults();
    let read = |key: &'static str, fallback: i64| async move {
        Ok::<_, sqlx::Error>(
            sqlx::query_scalar::<_, String>("SELECT value FROM site_settings WHERE key=$1")
                .bind(key)
                .fetch_optional(pool)
                .await?
                .and_then(|value| value.parse::<i64>().ok())
                .and_then(|value| validate_chat_group_link_joins(value).ok())
                .unwrap_or(fallback),
        )
    };
    Ok((
        read(CHAT_GROUP_LINK_JOINS_PER_RELAY_GROUP, group_fallback).await?,
        read(CHAT_GROUP_LINK_JOINS_PER_RELAY, relay_fallback).await?,
    ))
}

/// The largest `.kdbx` file Kutup Pass takes in an upload (an existing
/// vault brought in from KeePassXC or a backup), set under Administration →
/// Server settings. The browser opens a vault whole, so this bounds what an
/// upload makes it hold; a vault's own saves are never refused by it.
pub const PASS_VAULT_MAX_BYTES: &str = "pass.vault_max_bytes";
pub const PASS_VAULT_MAX_BYTES_DEFAULT: i64 = 64 * 1024 * 1024;

/// 1 MiB to 1 GiB.
pub fn validate_pass_vault_max_bytes(value: i64) -> Result<i64, &'static str> {
    if (1024 * 1024..=1024 * 1024 * 1024).contains(&value) {
        Ok(value)
    } else {
        Err("the largest Pass vault upload must be between 1 MiB and 1 GiB")
    }
}

/// The stored largest Pass vault upload, else its first value.
pub async fn pass_vault_max_bytes(pool: &PgPool) -> Result<i64, sqlx::Error> {
    Ok(
        sqlx::query_scalar::<_, String>("SELECT value FROM site_settings WHERE key=$1")
            .bind(PASS_VAULT_MAX_BYTES)
            .fetch_optional(pool)
            .await?
            .and_then(|value| value.parse::<i64>().ok())
            .and_then(|value| validate_pass_vault_max_bytes(value).ok())
            .unwrap_or(PASS_VAULT_MAX_BYTES_DEFAULT),
    )
}

/// How long an account may choose to keep its Drive file versions, in days
/// (docs/plans/drive-versions-v2.md), set under Administration → Server
/// settings → Drive. Stored as the days in ascending order, comma-separated.
/// A new account starts at 30 days (`accounts.version_retention_days`); an
/// account keeps a period an administrator later takes off the list until
/// it chooses another.
pub const DRIVE_VERSION_RETENTION_CHOICES: &str = "drive.version_retention_choices";
pub const DRIVE_VERSION_RETENTION_CHOICES_DEFAULT: [i32; 6] = [7, 30, 90, 180, 365, 3650];
/// The most choices the list holds, and the longest one (100 years).
pub const MAX_VERSION_RETENTION_CHOICES: usize = 20;
pub const MAX_VERSION_RETENTION_DAYS: i32 = 36_500;

/// One to 20 periods of 1 to 36500 days, ascending, none twice.
pub fn validate_version_retention_choices(days: &[i32]) -> Result<Vec<i32>, &'static str> {
    if days.is_empty() || days.len() > MAX_VERSION_RETENTION_CHOICES {
        return Err("version retention offers 1 to 20 periods");
    }
    if days
        .iter()
        .any(|&day| !(1..=MAX_VERSION_RETENTION_DAYS).contains(&day))
    {
        return Err("a version retention period is 1 to 36500 days");
    }
    if days.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("version retention periods are in ascending order, none twice");
    }
    Ok(days.to_vec())
}

/// The stored form of a checked list.
pub fn version_retention_choices_value(days: &[i32]) -> String {
    days.iter()
        .map(i32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// The periods an account may choose now: the stored ones, else the first
/// ones. Read on every change, so an administrator's edit applies at once.
pub async fn version_retention_choices<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
) -> Result<Vec<i32>, sqlx::Error> {
    let stored: Option<String> =
        sqlx::query_scalar("SELECT value FROM site_settings WHERE key = $1")
            .bind(DRIVE_VERSION_RETENTION_CHOICES)
            .fetch_optional(executor)
            .await?;
    Ok(stored
        .and_then(|value| {
            value
                .split(',')
                .map(|day| day.trim().parse::<i32>().ok())
                .collect::<Option<Vec<_>>>()
        })
        .and_then(|days| validate_version_retention_choices(&days).ok())
        .unwrap_or_else(|| DRIVE_VERSION_RETENTION_CHOICES_DEFAULT.to_vec()))
}

/// Group avatars on this home (docs/plans/pairwise-groups.md, "Avatar"):
/// the largest blob it takes (one of the avatar lengths), the most its
/// avatars may take per group (the current blob and a pending upload), and
/// how long an upload waits for a change to name it, set under
/// Administration → Server settings.
pub const CHAT_GROUP_AVATAR_MAX_BYTES: &str = "chat.group_avatar_max_bytes";
pub const CHAT_GROUP_AVATAR_STORAGE_BYTES: &str = "chat.group_avatar_storage_per_group_bytes";
pub const CHAT_GROUP_AVATAR_PENDING_SECONDS: &str = "chat.group_avatar_pending_seconds";

/// A home's avatar limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AvatarLimits {
    pub max_bytes: i64,
    pub storage_bytes: i64,
    pub pending_seconds: i64,
}

impl AvatarLimits {
    /// The first values: the largest blob, room for two of them (so a
    /// group can always swap its avatar), a day.
    pub const DEFAULT: AvatarLimits = AvatarLimits {
        max_bytes: 41_001,
        storage_bytes: 2 * 41_001,
        pending_seconds: 24 * 3600,
    };
    /// The most storage a group's avatars may be given: two of the largest.
    pub const MAX_STORAGE_BYTES: i64 = 2 * 41_001;

    /// Checks the three together: the largest blob one of the avatar
    /// lengths, the storage room for two of them (a swap needs the old and
    /// the new) and at most two of the largest, the wait a minute to a week.
    pub fn validate(self) -> Result<Self, &'static str> {
        let lengths = kutup_chat_proto::group_route::GROUP_AVATAR_BLOB_LENGTHS;
        if !usize::try_from(self.max_bytes).is_ok_and(|value| lengths.contains(&value)) {
            return Err("the largest group avatar is 8233, 16425, 32809 or 41001 bytes");
        }
        if !(2 * self.max_bytes..=Self::MAX_STORAGE_BYTES).contains(&self.storage_bytes) {
            return Err(
                "group avatar storage is at least twice the largest avatar and at most 82002 bytes",
            );
        }
        if !(60..=7 * 24 * 3600).contains(&self.pending_seconds) {
            return Err("an avatar upload waits 60 seconds to a week");
        }
        Ok(self)
    }
}

/// The avatar limits now: the stored ones, else the first values; a stored
/// set that doesn't hold together (checked when stored) gives the first
/// values. Read on every upload and change.
pub async fn chat_group_avatar_limits(pool: &PgPool) -> Result<AvatarLimits, sqlx::Error> {
    let read = |key: &'static str| async move {
        sqlx::query_scalar::<_, String>("SELECT value FROM site_settings WHERE key=$1")
            .bind(key)
            .fetch_optional(pool)
            .await
            .map(|value| value.and_then(|value| value.parse::<i64>().ok()))
    };
    let default = AvatarLimits::DEFAULT;
    let limits = AvatarLimits {
        max_bytes: read(CHAT_GROUP_AVATAR_MAX_BYTES)
            .await?
            .unwrap_or(default.max_bytes),
        storage_bytes: read(CHAT_GROUP_AVATAR_STORAGE_BYTES)
            .await?
            .unwrap_or(default.storage_bytes),
        pending_seconds: read(CHAT_GROUP_AVATAR_PENDING_SECONDS)
            .await?
            .unwrap_or(default.pending_seconds),
    };
    Ok(limits.validate().unwrap_or(default))
}

/// What a [`NumericSetting`]'s value counts, for showing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum SettingUnit {
    Bytes,
    Count,
    Seconds,
    Days,
}

/// The Server settings page's section a [`NumericSetting`] is shown in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum SettingSection {
    ChatMulti,
    Calendar,
    ChatLinking,
    TwoFactor,
    Drive,
    Federation,
    Privacy,
    Backups,
    Mail,
    AccountRecords,
    Pass,
    Sessions,
}

/// A whole-number setting administrators set: its key, its field in
/// `/api/v1/admin/settings`, its first value, its range, what it counts, and
/// whether one account may have its own value (docs/plans/settings-
/// registry.md: only a setting that limits one account).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NumericSetting {
    pub key: &'static str,
    pub field: &'static str,
    pub default: i64,
    pub min: i64,
    pub max: i64,
    pub unit: SettingUnit,
    pub per_account: bool,
}

impl NumericSetting {
    pub fn validate(&self, value: i64) -> Result<i64, String> {
        if (self.min..=self.max).contains(&value) {
            Ok(value)
        } else {
            Err(format!(
                "{} is between {} and {}",
                self.field, self.min, self.max
            ))
        }
    }

    /// The site's value: the stored one, else the first (on the pool, or in
    /// a transaction). Only for a setting that doesn't limit one account: one
    /// that does is read with [`Self::load_for`], or, where no account is in
    /// hand, [`Self::load_site`], saying so.
    pub async fn load<'e, E: sqlx::PgExecutor<'e>>(&self, executor: E) -> Result<i64, sqlx::Error> {
        debug_assert!(
            !self.per_account,
            "{} limits one account: load_for, or load_site where no account is in hand",
            self.field
        );
        if self.per_account {
            tracing::error!(
                setting = self.field,
                "a per-account setting read without its account; the site's value applies"
            );
        }
        self.load_site(executor).await
    }

    /// The site's value of any setting, a per-account one included: for a
    /// read that has no account (public settings, a peer server's objects,
    /// the admin pages).
    pub async fn load_site<'e, E: sqlx::PgExecutor<'e>>(
        &self,
        executor: E,
    ) -> Result<i64, sqlx::Error> {
        Ok(self.resolve(
            None,
            sqlx::query_scalar::<_, String>("SELECT value FROM site_settings WHERE key=$1")
                .bind(self.key)
                .fetch_optional(executor)
                .await?,
        ))
    }

    /// The value for `account`: its own (where the setting takes one), else
    /// the site's, else the first; each outside the range is passed over.
    pub async fn load_for<'e, E: sqlx::PgExecutor<'e>>(
        &self,
        executor: E,
        account: uuid::Uuid,
    ) -> Result<i64, sqlx::Error> {
        let (own, site): (Option<i64>, Option<String>) = sqlx::query_as(
            "SELECT (SELECT value FROM account_entitlements WHERE account_id = $2 AND key = $1),
                    (SELECT value FROM site_settings WHERE key = $1)",
        )
        .bind(self.key)
        .bind(account)
        .fetch_one(executor)
        .await?;
        Ok(self.resolve(own.filter(|_| self.per_account), site))
    }

    /// The value from an account's own and the site's, as stored.
    pub fn resolve(&self, own: Option<i64>, site: Option<String>) -> i64 {
        self.source(own, site).0
    }

    /// The value from an account's own and the site's, as stored, and where
    /// it came from.
    pub fn source(&self, own: Option<i64>, site: Option<String>) -> (i64, ValueSource) {
        if let Some(own) = own.and_then(|value| self.validate(value).ok()) {
            return (own, ValueSource::Account);
        }
        match site
            .and_then(|value| value.parse::<i64>().ok())
            .and_then(|value| self.validate(value).ok())
        {
            Some(site) => (site, ValueSource::Site),
            None => (self.default, ValueSource::Default),
        }
    }
}

/// Where a value in effect comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum ValueSource {
    /// The account's own value.
    Account,
    /// The value administrators set for the site.
    Site,
    /// The first value (none set).
    Default,
}

/// Multi-recipient sends (docs/plans/pairwise-groups.md, slice 2 §1 and §4),
/// with Signal's values first: the largest message one recipient gets, the
/// request's size before its per-recipient headers, how many accounts one
/// request names, and the bytes one address may send a minute.
pub const CHAT_MULTI_MAX_MESSAGE_BYTES: NumericSetting = NumericSetting {
    key: "chat.multi_max_message_bytes",
    field: "chatMultiMaxMessageBytes",
    default: 96 * 1024,
    min: 4 * 1024,
    max: 1024 * 1024,
    unit: SettingUnit::Bytes,
    per_account: false,
};
pub const CHAT_MULTI_BASE_BYTES: NumericSetting = NumericSetting {
    key: "chat.multi_base_bytes",
    field: "chatMultiBaseBytes",
    default: 256 * 1024,
    min: 4 * 1024,
    max: 4 * 1024 * 1024,
    unit: SettingUnit::Bytes,
    per_account: false,
};
pub const CHAT_MULTI_MAX_RECIPIENTS: NumericSetting = NumericSetting {
    key: "chat.multi_max_recipients",
    field: "chatMultiMaxRecipients",
    default: 256,
    min: 1,
    max: kutup_chat_proto::MAX_SEALED_MULTI_RECIPIENTS as i64,
    unit: SettingUnit::Count,
    per_account: false,
};
pub const CHAT_MULTI_IP_BYTES_PER_MIN: NumericSetting = NumericSetting {
    key: "chat.multi_ip_bytes_per_min",
    field: "chatMultiIpBytesPerMin",
    default: 32 * 1024 * 1024,
    min: 1024 * 1024,
    max: 1024 * 1024 * 1024,
    unit: SettingUnit::Bytes,
    per_account: false,
};
/// Group send endorsements (docs/plans/group-send-endorsements.md §3.6): the
/// multi-recipient sends one recipient account takes a minute across every
/// sender (the real limit; one over it gets its copy pairwise), and the
/// requests one token may make a minute (weak: it caps replays of one send).
pub const CHAT_MULTI_PER_RECIPIENT_PER_MIN: NumericSetting = NumericSetting {
    key: "chat.multi_per_recipient_per_min",
    field: "chatMultiPerRecipientPerMin",
    default: 1_200,
    min: 1,
    max: 1_000_000,
    unit: SettingUnit::Count,
    per_account: false,
};
pub const CHAT_MULTI_PER_TOKEN_PER_MIN: NumericSetting = NumericSetting {
    key: "chat.multi_per_token_per_min",
    field: "chatMultiPerTokenPerMin",
    default: 60,
    min: 1,
    max: 100_000,
    unit: SettingUnit::Count,
    per_account: false,
};
/// Endorsements one account may fetch a day from this server (§3.2; a
/// client needs one a day).
pub const CHAT_GROUP_SEND_ENDORSEMENTS_PER_DAY: NumericSetting = NumericSetting {
    key: "chat.group_send_endorsements_per_day",
    field: "chatGroupSendEndorsementsPerDay",
    default: 48,
    min: 1,
    max: 10_000,
    unit: SettingUnit::Count,
    per_account: false,
};
/// Blobs one member may upload to one group a day, on the group's home
/// (§3.3; one a day, with room for retries).
pub const CHAT_GROUP_ENDORSEMENT_UPLOADS_PER_DAY: NumericSetting = NumericSetting {
    key: "chat.group_endorsement_uploads_per_day",
    field: "chatGroupEndorsementUploadsPerDay",
    default: 8,
    min: 1,
    max: 1_000,
    unit: SettingUnit::Count,
    per_account: false,
};
/// The most blobs one endorsement read answers (§3.3); a page must fit one
/// sealed group answer, so at most 200.
pub const CHAT_GROUP_ENDORSEMENT_PAGE_SIZE: NumericSetting = NumericSetting {
    key: "chat.group_endorsement_page_size",
    field: "chatGroupEndorsementPageSize",
    default: 100,
    min: 1,
    max: kutup_chat_proto::group_send::MAX_ENDORSEMENT_PAGE as i64,
    unit: SettingUnit::Count,
    per_account: false,
};
/// What one origin server may deliver here in multi-recipient sends a
/// minute, all its users together: requests and bytes (never counted per
/// stored recipient).
pub const CHAT_MULTI_ORIGIN_REQUESTS_PER_MIN: NumericSetting = NumericSetting {
    key: "chat.multi_origin_requests_per_min",
    field: "chatMultiOriginRequestsPerMin",
    default: 6_000,
    min: 1,
    max: 1_000_000,
    unit: SettingUnit::Count,
    per_account: false,
};
pub const CHAT_MULTI_ORIGIN_BYTES_PER_MIN: NumericSetting = NumericSetting {
    key: "chat.multi_origin_bytes_per_min",
    field: "chatMultiOriginBytesPerMin",
    default: 512 * 1024 * 1024,
    min: 1024 * 1024,
    max: 16 * 1024 * 1024 * 1024,
    unit: SettingUnit::Bytes,
    per_account: false,
};
/// The most members (and open invitations) a group hosted here may have:
/// the working limit under the format's ceiling
/// (`kutup_chat_proto::group::MAX_GROUP_MEMBERS`). At most 256 until larger
/// groups are measured (docs/plans/pairwise-groups.md §7: a key change is
/// up to ten distributions per member); `CHAT_GROUP_MAX_MEMBERS` only seeds
/// it.
pub const CHAT_GROUP_MAX_MEMBERS: NumericSetting = NumericSetting {
    key: "chat.group_max_members",
    field: "chatGroupMaxMembers",
    default: 256,
    min: 1,
    max: 256,
    unit: SettingUnit::Count,
    per_account: false,
};
const _: () =
    assert!(CHAT_GROUP_MAX_MEMBERS.max as usize <= kutup_chat_proto::group::MAX_GROUP_MEMBERS);

/// Writes `initial` (from `CHAT_GROUP_MAX_MEMBERS`) as the group member
/// limit when none is stored yet; the administrators' value wins after.
pub async fn seed_chat_group_max_members(pool: &PgPool, initial: usize) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO site_settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING",
    )
    .bind(CHAT_GROUP_MAX_MEMBERS.key)
    .bind(initial.to_string())
    .execute(pool)
    .await?;
    Ok(())
}

/// Every multi-recipient setting, as `/api/v1/admin/settings` lists them.
pub const CHAT_MULTI_SETTINGS: [NumericSetting; 12] = [
    CHAT_GROUP_MAX_MEMBERS,
    CHAT_MULTI_MAX_MESSAGE_BYTES,
    CHAT_MULTI_BASE_BYTES,
    CHAT_MULTI_MAX_RECIPIENTS,
    CHAT_MULTI_IP_BYTES_PER_MIN,
    CHAT_MULTI_PER_RECIPIENT_PER_MIN,
    CHAT_MULTI_PER_TOKEN_PER_MIN,
    CHAT_MULTI_ORIGIN_REQUESTS_PER_MIN,
    CHAT_MULTI_ORIGIN_BYTES_PER_MIN,
    CHAT_GROUP_SEND_ENDORSEMENTS_PER_DAY,
    CHAT_GROUP_ENDORSEMENT_UPLOADS_PER_DAY,
    CHAT_GROUP_ENDORSEMENT_PAGE_SIZE,
];

/// Calendars (docs/plans/calendar.md, E1): how many one account owns, the
/// events one calendar holds, and the changes one events sync carries
/// (Proton's 25, its practical event cap, and its batch of 10).
pub const CALENDARS_PER_ACCOUNT: NumericSetting = NumericSetting {
    key: "calendar.calendars_per_account",
    field: "calendarsPerAccount",
    default: 25,
    min: 1,
    max: 1000,
    unit: SettingUnit::Count,
    per_account: true,
};
pub const CALENDAR_EVENTS_PER_CALENDAR: NumericSetting = NumericSetting {
    key: "calendar.events_per_calendar",
    field: "calendarEventsPerCalendar",
    default: 25_000,
    min: 1,
    max: 1_000_000,
    unit: SettingUnit::Count,
    per_account: false,
};
pub const CALENDAR_SYNC_BATCH: NumericSetting = NumericSetting {
    key: "calendar.sync_batch",
    field: "calendarSyncBatch",
    default: 10,
    min: 1,
    max: 100,
    unit: SettingUnit::Count,
    per_account: false,
};
/// The largest COUNT a repeating event takes (Proton's 49; the format's
/// 499 is for invitations, E4).
pub const CALENDAR_MAX_COUNT: NumericSetting = NumericSetting {
    key: "calendar.max_count",
    field: "calendarMaxCount",
    default: 49,
    min: 1,
    max: 499,
    unit: SettingUnit::Count,
    per_account: false,
};
/// Reminders a member's list for one event takes, and for a calendar's
/// defaults (Proton's 10 and 5).
pub const CALENDAR_REMINDERS_PER_EVENT: NumericSetting = NumericSetting {
    key: "calendar.reminders_per_event",
    field: "calendarRemindersPerEvent",
    default: 10,
    min: 1,
    max: 50,
    unit: SettingUnit::Count,
    per_account: false,
};
pub const CALENDAR_DEFAULT_REMINDERS: NumericSetting = NumericSetting {
    key: "calendar.default_reminders",
    field: "calendarDefaultReminders",
    default: 5,
    min: 1,
    max: 20,
    unit: SettingUnit::Count,
    per_account: false,
};
/// How late a reminder may still fire, in seconds (Proton's web: a minute);
/// later ones are skipped.
pub const CALENDAR_REMINDER_LATENESS_SECONDS: NumericSetting = NumericSetting {
    key: "calendar.reminder_lateness_seconds",
    field: "calendarReminderLatenessSeconds",
    default: 60,
    min: 10,
    max: 3600,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// How often the reminder job looks for due alarms, in seconds.
pub const CALENDAR_ALARM_TICK_SECONDS: NumericSetting = NumericSetting {
    key: "calendar.alarm_tick_seconds",
    field: "calendarAlarmTickSeconds",
    default: 20,
    min: 5,
    max: 300,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// Due alarms the job takes at once (it takes batches until none is due).
pub const CALENDAR_ALARM_BATCH: NumericSetting = NumericSetting {
    key: "calendar.alarm_batch",
    field: "calendarAlarmBatch",
    default: 200,
    min: 10,
    max: 5000,
    unit: SettingUnit::Count,
    per_account: false,
};
/// Of one batch, the most one account's alarms take: one account's many
/// never make everyone else's late.
pub const CALENDAR_ALARM_BATCH_PER_ACCOUNT: NumericSetting = NumericSetting {
    key: "calendar.alarm_batch_per_account",
    field: "calendarAlarmBatchPerAccount",
    default: 20,
    min: 1,
    max: 1000,
    unit: SettingUnit::Count,
    per_account: false,
};
/// Reminder pushes and emails the job sends at the same time.
pub const CALENDAR_ALARM_SENDS: NumericSetting = NumericSetting {
    key: "calendar.alarm_sends",
    field: "calendarAlarmSends",
    default: 16,
    min: 1,
    max: 256,
    unit: SettingUnit::Count,
    per_account: false,
};
/// The most alarms an account keeps (an event's reminders past it fire
/// nothing until others are gone).
pub const CALENDAR_ALARMS_PER_ACCOUNT: NumericSetting = NumericSetting {
    key: "calendar.alarms_per_account",
    field: "calendarAlarmsPerAccount",
    default: 10_000,
    min: 100,
    max: 1_000_000,
    unit: SettingUnit::Count,
    per_account: true,
};
/// Browsers one account keeps taking reminder pushes (a new one past it
/// ends the longest-held).
pub const CALENDAR_PUSH_SUBSCRIPTIONS_PER_ACCOUNT: NumericSetting = NumericSetting {
    key: "calendar.push_subscriptions_per_account",
    field: "calendarPushSubscriptionsPerAccount",
    default: 10,
    min: 1,
    max: 100,
    unit: SettingUnit::Count,
    per_account: true,
};
/// Events whose alarms the job recomputes at once after a member's
/// defaults or zone change.
pub const CALENDAR_RECOMPUTE_BATCH: NumericSetting = NumericSetting {
    key: "calendar.recompute_batch",
    field: "calendarRecomputeBatch",
    default: 500,
    min: 10,
    max: 10_000,
    unit: SettingUnit::Count,
    per_account: false,
};
/// Alarms one page of `/api/v1/calendar/alarms` answers.
pub const CALENDAR_ALARMS_PAGE: NumericSetting = NumericSetting {
    key: "calendar.alarms_page",
    field: "calendarAlarmsPage",
    default: 100,
    min: 10,
    max: 1000,
    unit: SettingUnit::Count,
    per_account: false,
};
/// The widest window one events query asks, in days, and the events one
/// page answers.
pub const CALENDAR_WINDOW_DAYS: NumericSetting = NumericSetting {
    key: "calendar.window_days",
    field: "calendarWindowDays",
    default: 400,
    min: 1,
    max: 3660,
    unit: SettingUnit::Days,
    per_account: false,
};
pub const CALENDAR_EVENTS_PAGE: NumericSetting = NumericSetting {
    key: "calendar.events_page",
    field: "calendarEventsPage",
    default: 1000,
    min: 10,
    max: 5000,
    unit: SettingUnit::Count,
    per_account: false,
};
/// Sharing (docs/plans/calendar-e3.md): the members one calendar takes
/// (pending invitations count; Proton's 49), its links (Proton's 5), and
/// whether links with the key in the address are allowed (1, as Proton; 0
/// off: the server reads the calendar on each fetch of one).
pub const CALENDAR_MEMBERS_PER_CALENDAR: NumericSetting = NumericSetting {
    key: "calendar.members_per_calendar",
    field: "calendarMembersPerCalendar",
    default: 49,
    min: 1,
    max: 500,
    unit: SettingUnit::Count,
    per_account: true,
};
pub const CALENDAR_LINKS_PER_CALENDAR: NumericSetting = NumericSetting {
    key: "calendar.links_per_calendar",
    field: "calendarLinksPerCalendar",
    default: 5,
    min: 0,
    max: 50,
    unit: SettingUnit::Count,
    per_account: true,
};
pub const CALENDAR_QUERY_LINKS_ALLOWED: NumericSetting = NumericSetting {
    key: "calendar.query_links_allowed",
    field: "calendarQueryLinksAllowed",
    default: 1,
    min: 0,
    max: 1,
    unit: SettingUnit::Count,
    per_account: false,
};
/// How long an invitation waits to be accepted before it is swept.
pub const CALENDAR_INVITATION_DAYS: NumericSetting = NumericSetting {
    key: "calendar.invitation_days",
    field: "calendarInvitationDays",
    default: 7,
    min: 1,
    max: 365,
    unit: SettingUnit::Days,
    per_account: false,
};
/// The widest window one busy-times query asks, in days.
pub const CALENDAR_BUSY_WINDOW_DAYS: NumericSetting = NumericSetting {
    key: "calendar.busy_window_days",
    field: "calendarBusyWindowDays",
    default: 31,
    min: 1,
    max: 366,
    unit: SettingUnit::Days,
    per_account: false,
};
/// The key generations one calendar keeps (each removal, leave or read
/// invitation that went makes one). Past it a removal is refused until the
/// limit is raised; compacting old generations is on the roadmap.
pub const CALENDAR_KEY_GENERATIONS: NumericSetting = NumericSetting {
    key: "calendar.key_generations",
    field: "calendarKeyGenerations",
    default: 1000,
    min: 2,
    max: 100_000,
    unit: SettingUnit::Count,
    per_account: false,
};
/// An `.ics` import's largest file and most components (Proton's 10 MB and
/// 15,000, `MAX_IMPORT_FILE_SIZE`, `MAX_IMPORT_EVENTS`): the browser reads
/// and checks the file, then sends its events through the events sync.
pub const CALENDAR_IMPORT_MAX_BYTES: NumericSetting = NumericSetting {
    key: "calendar.import_max_bytes",
    field: "calendarImportMaxBytes",
    default: 10 * MIB,
    min: 64 * 1024,
    max: 100 * MIB,
    unit: SettingUnit::Bytes,
    per_account: true,
};
pub const CALENDAR_IMPORT_MAX_EVENTS: NumericSetting = NumericSetting {
    key: "calendar.import_max_events",
    field: "calendarImportMaxEvents",
    default: 15_000,
    min: 1,
    max: 100_000,
    unit: SettingUnit::Count,
    per_account: true,
};
/// Invitations (docs/plans/calendar-e4.md): the attendees one event lists
/// (Proton's 100; the attendee part's format takes 500).
pub const CALENDAR_ATTENDEES_PER_EVENT: NumericSetting = NumericSetting {
    key: "calendar.attendees_per_event",
    field: "calendarAttendeesPerEvent",
    default: 100,
    min: 1,
    max: 500,
    unit: SettingUnit::Count,
    per_account: false,
};
/// The largest COUNT of a repeating event an invitation received takes
/// (Proton's 499).
pub const CALENDAR_INVITATION_COUNT_MAX: NumericSetting = NumericSetting {
    key: "calendar.invitation_count_max",
    field: "calendarInvitationCountMax",
    default: 499,
    min: 1,
    max: 499,
    unit: SettingUnit::Count,
    per_account: false,
};
/// The people whose busy times the event editor shows at once (Proton's 10).
pub const CALENDAR_BUSY_SHOWN_MAX: NumericSetting = NumericSetting {
    key: "calendar.busy_shown_max",
    field: "calendarBusyShownMax",
    default: 10,
    min: 1,
    max: 50,
    unit: SettingUnit::Count,
    per_account: false,
};
/// The largest `.ics` part of a message Mail reads as an invitation.
pub const CALENDAR_INVITATION_ICS_MAX_BYTES: NumericSetting = NumericSetting {
    key: "calendar.invitation_ics_max_bytes",
    field: "calendarInvitationIcsMaxBytes",
    default: MIB,
    min: 16 * 1024,
    max: 10 * MIB,
    unit: SettingUnit::Bytes,
    per_account: false,
};
/// Invitations from Kutup organizers one account holds at once (each puts
/// an event in their calendar without a mail being opened): past it, new
/// ones come by mail only.
pub const CALENDAR_INVITATIONS_PER_ACCOUNT: NumericSetting = NumericSetting {
    key: "calendar.invitations_per_account",
    field: "calendarInvitationsPerAccount",
    default: 2000,
    min: 1,
    max: 100_000,
    unit: SettingUnit::Count,
    per_account: true,
};
/// How many invitations one organizer may have open with one account at
/// once (security review M5): one sender can't fill another's list.
pub const CALENDAR_INVITATIONS_PER_ORGANIZER: NumericSetting = NumericSetting {
    key: "calendar.invitations_per_organizer",
    field: "calendarInvitationsPerOrganizer",
    default: 100,
    min: 1,
    max: 100_000,
    unit: SettingUnit::Count,
    per_account: true,
};
/// Calendars from a URL (docs/plans/calendar.md, E5a): how often the server
/// fetches a feed again, how many one account subscribes to (Proton's 25
/// calendars in all), and how big a feed may be.
pub const CALENDAR_FEED_REFRESH_HOURS: NumericSetting = NumericSetting {
    key: "calendar.feed_refresh_hours",
    field: "calendarFeedRefreshHours",
    default: 6,
    min: 1,
    max: 168,
    unit: SettingUnit::Count,
    per_account: false,
};
pub const CALENDAR_FEEDS_PER_ACCOUNT: NumericSetting = NumericSetting {
    key: "calendar.feeds_per_account",
    field: "calendarFeedsPerAccount",
    default: 10,
    min: 0,
    max: 1000,
    unit: SettingUnit::Count,
    per_account: true,
};
pub const CALENDAR_FEED_MAX_BYTES: NumericSetting = NumericSetting {
    key: "calendar.feed_max_bytes",
    field: "calendarFeedMaxBytes",
    default: 10 * MIB,
    min: 64 * 1024,
    max: 100 * MIB,
    unit: SettingUnit::Bytes,
    per_account: false,
};
pub const CALENDAR_FEED_MAX_EVENTS: NumericSetting = NumericSetting {
    key: "calendar.feed_max_events",
    field: "calendarFeedMaxEvents",
    default: 5_000,
    min: 1,
    max: 100_000,
    unit: SettingUnit::Count,
    per_account: false,
};
pub const CALENDAR_FEED_TIMEOUT_SECONDS: NumericSetting = NumericSetting {
    key: "calendar.feed_timeout_seconds",
    field: "calendarFeedTimeoutSeconds",
    default: 30,
    min: 5,
    max: 300,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// Feeds one refresh pass takes on (the rest wait for the next pass).
pub const CALENDAR_FEED_BATCH: NumericSetting = NumericSetting {
    key: "calendar.feed_batch",
    field: "calendarFeedBatch",
    default: 20,
    min: 1,
    max: 1000,
    unit: SettingUnit::Count,
    per_account: false,
};
/// Events one page of `events/revisions` lists (ids and revisions only:
/// what the browser's search index compares with what it holds).
pub const CALENDAR_REVISIONS_PAGE: NumericSetting = NumericSetting {
    key: "calendar.revisions_page",
    field: "calendarRevisionsPage",
    default: 5_000,
    min: 100,
    max: 50_000,
    unit: SettingUnit::Count,
    per_account: false,
};
pub const CALENDAR_SETTINGS: [NumericSetting; 38] = [
    CALENDARS_PER_ACCOUNT,
    CALENDAR_EVENTS_PER_CALENDAR,
    CALENDAR_SYNC_BATCH,
    CALENDAR_MAX_COUNT,
    CALENDAR_REMINDERS_PER_EVENT,
    CALENDAR_DEFAULT_REMINDERS,
    CALENDAR_REMINDER_LATENESS_SECONDS,
    CALENDAR_ALARM_TICK_SECONDS,
    CALENDAR_ALARM_BATCH,
    CALENDAR_ALARM_BATCH_PER_ACCOUNT,
    CALENDAR_ALARM_SENDS,
    CALENDAR_ALARMS_PER_ACCOUNT,
    CALENDAR_RECOMPUTE_BATCH,
    CALENDAR_PUSH_SUBSCRIPTIONS_PER_ACCOUNT,
    CALENDAR_ALARMS_PAGE,
    CALENDAR_WINDOW_DAYS,
    CALENDAR_EVENTS_PAGE,
    CALENDAR_MEMBERS_PER_CALENDAR,
    CALENDAR_LINKS_PER_CALENDAR,
    CALENDAR_QUERY_LINKS_ALLOWED,
    CALENDAR_INVITATION_DAYS,
    CALENDAR_BUSY_WINDOW_DAYS,
    CALENDAR_KEY_GENERATIONS,
    CALENDAR_IMPORT_MAX_BYTES,
    CALENDAR_IMPORT_MAX_EVENTS,
    CALENDAR_ATTENDEES_PER_EVENT,
    CALENDAR_INVITATION_COUNT_MAX,
    CALENDAR_BUSY_SHOWN_MAX,
    CALENDAR_INVITATION_ICS_MAX_BYTES,
    CALENDAR_INVITATIONS_PER_ACCOUNT,
    CALENDAR_INVITATIONS_PER_ORGANIZER,
    CALENDAR_FEED_REFRESH_HOURS,
    CALENDAR_FEEDS_PER_ACCOUNT,
    CALENDAR_FEED_MAX_BYTES,
    CALENDAR_FEED_MAX_EVENTS,
    CALENDAR_FEED_TIMEOUT_SECONDS,
    CALENDAR_FEED_BATCH,
    CALENDAR_REVISIONS_PAGE,
];

/// How long a Chat link token, and the provisioning socket of the device
/// it links, stay usable (docs/plans/account-identity-key.md).
pub const CHAT_LINK_TOKEN_SECONDS: NumericSetting = NumericSetting {
    key: "chat.link_token_seconds",
    field: "chatLinkTokenSeconds",
    default: 600,
    min: 60,
    max: 3600,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// Link tokens one account may hold unused at once.
pub const CHAT_LINK_TOKENS_PER_ACCOUNT: NumericSetting = NumericSetting {
    key: "chat.link_tokens_per_account",
    field: "chatLinkTokensPerAccount",
    default: 3,
    min: 1,
    max: 20,
    unit: SettingUnit::Count,
    per_account: true,
};
/// The largest provisioning message body relayed, in bytes (at most the
/// format's own, `MAX_PROVISION_BODY_BYTES`).
pub const CHAT_PROVISION_BODY_BYTES: NumericSetting = NumericSetting {
    key: "chat.provision_body_bytes",
    field: "chatProvisionBodyBytes",
    default: kutup_chat_proto::MAX_PROVISION_BODY_BYTES as i64,
    min: 4 * 1024,
    max: kutup_chat_proto::MAX_PROVISION_BODY_BYTES as i64,
    unit: SettingUnit::Bytes,
    per_account: false,
};
/// Chat installations one account may have (Chat V1's hard cap is 10).
pub const CHAT_MAX_ACTIVE_DEVICES: NumericSetting = NumericSetting {
    key: "chat.max_active_devices",
    field: "chatMaxActiveDevices",
    default: 10,
    min: 1,
    max: 10,
    unit: SettingUnit::Count,
    per_account: true,
};
/// How long a provisioning socket's ticket stays usable, in seconds.
pub const CHAT_PROVISIONING_TICKET_SECONDS: NumericSetting = NumericSetting {
    key: "chat.provisioning_ticket_seconds",
    field: "chatProvisioningTicketSeconds",
    default: 60,
    min: 10,
    max: 600,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// Provisioning sockets one account may hold open at once.
pub const CHAT_PROVISIONING_SOCKETS_PER_ACCOUNT: NumericSetting = NumericSetting {
    key: "chat.provisioning_sockets_per_account",
    field: "chatProvisioningSocketsPerAccount",
    default: 3,
    min: 1,
    max: 20,
    unit: SettingUnit::Count,
    per_account: true,
};
/// The largest sync one identity distribution carries to one device, in
/// bytes (its ciphertext).
pub const CHAT_DISTRIBUTION_MESSAGE_BYTES: NumericSetting = NumericSetting {
    key: "chat.distribution_message_bytes",
    field: "chatDistributionMessageBytes",
    default: 64 * 1024,
    min: 1024,
    max: 1024 * 1024,
    unit: SettingUnit::Bytes,
    per_account: false,
};
/// Every device of one account, of every kind (docs/plans/one-device-list.md):
/// the entries its manifest may list. The format's own cap is 127; one
/// browser holds several (Chat, Office, Drive), so the default leaves room
/// for a few browsers and the CLI.
pub const DEVICES_PER_ACCOUNT: NumericSetting = NumericSetting {
    key: "account.devices_per_account",
    field: "devicesPerAccount",
    default: 32,
    min: 1,
    max: kutup_chat_proto::MAX_ACCOUNT_MANIFEST_DEVICES as i64,
    unit: SettingUnit::Count,
    per_account: true,
};
/// How long a device row may wait to be listed in its account's manifest
/// before another device's publication drops it, in seconds: a device
/// registers, then lists itself (docs/plans/one-device-list.md §8). Its
/// frames and messages are refused until it is listed either way.
pub const DEVICE_LISTING_GRACE_SECONDS: NumericSetting = NumericSetting {
    key: "account.device_listing_grace_seconds",
    field: "deviceListingGraceSeconds",
    default: 600,
    min: 60,
    max: 86_400,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// How long a file's home trusts its cached manifest of an editor's account
/// on another server before it reads the account's head again, in seconds:
/// how long a device removed there may still have its frames taken here
/// (docs/plans/one-device-list.md §8).
pub const REMOTE_MANIFEST_MAX_AGE_SECONDS: NumericSetting = NumericSetting {
    key: "server.remote_manifest_max_age_seconds",
    field: "remoteManifestMaxAgeSeconds",
    default: 300,
    min: 60,
    max: 86_400,
    unit: SettingUnit::Seconds,
    per_account: false,
};
pub const DEVICE_SETTINGS: [NumericSetting; 3] = [
    DEVICES_PER_ACCOUNT,
    DEVICE_LISTING_GRACE_SECONDS,
    REMOTE_MANIFEST_MAX_AGE_SECONDS,
];

pub const CHAT_IDENTITY_SETTINGS: [NumericSetting; 7] = [
    CHAT_LINK_TOKEN_SECONDS,
    CHAT_LINK_TOKENS_PER_ACCOUNT,
    CHAT_PROVISION_BODY_BYTES,
    CHAT_MAX_ACTIVE_DEVICES,
    CHAT_PROVISIONING_TICKET_SECONDS,
    CHAT_PROVISIONING_SOCKETS_PER_ACCOUNT,
    CHAT_DISTRIBUTION_MESSAGE_BYTES,
];

/// Two-factor sign-in (docs/plans/security-keys.md, D2): how many recovery
/// codes are made at once (Proton's 16).
pub const TWO_FACTOR_RECOVERY_CODES: NumericSetting = NumericSetting {
    key: "account.two_factor_recovery_codes",
    field: "twoFactorRecoveryCodes",
    default: 16,
    min: 4,
    max: 64,
    unit: SettingUnit::Count,
    per_account: true,
};
/// The authenticator app's codes taken either side of now, in 30-second
/// steps (RFC 6238 §5.2's allowed drift): 1 takes the previous and the next
/// step's code too. Each code still signs in once (`accounts.totp_last_step`).
pub const TOTP_SKEW_STEPS: NumericSetting = NumericSetting {
    key: "account.totp_skew_steps",
    field: "totpSkewSteps",
    default: 1,
    min: 0,
    max: 2,
    unit: SettingUnit::Count,
    per_account: true,
};
/// Security keys one account may add (docs/plans/security-keys.md, D3;
/// Proton allows 4): room for a backup key per device.
pub const SECURITY_KEYS_PER_ACCOUNT: NumericSetting = NumericSetting {
    key: "account.security_keys_per_account",
    field: "securityKeysPerAccount",
    default: 10,
    min: 1,
    max: 50,
    unit: SettingUnit::Count,
    per_account: true,
};
/// How long a security key prompt (adding a key, or signing in with one)
/// stays open, in seconds.
pub const WEBAUTHN_CEREMONY_SECONDS: NumericSetting = NumericSetting {
    key: "account.webauthn_ceremony_seconds",
    field: "webauthnCeremonySeconds",
    default: 300,
    min: 60,
    max: 600,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// How long the separate dump of the account data keys is kept, in days
/// (docs/plans/server-personal-data.md, A2): a deleted account's key is in no
/// copy after this long, so its sealed fields are unreadable in every backup.
/// `scripts/backup-postgres.sh` reads it.
pub const KEY_BACKUP_KEEP_DAYS: NumericSetting = NumericSetting {
    key: "server.retention.key_backup_days",
    field: "keyBackupKeepDays",
    default: 7,
    min: 1,
    max: 90,
    unit: SettingUnit::Days,
    per_account: false,
};
/// How long an account's security events are kept, in days (its newest 500
/// at most; docs/plans/server-personal-data.md, A8). The account's security
/// page says it.
pub const SECURITY_EVENT_RETENTION_DAYS: NumericSetting = NumericSetting {
    key: "server.retention.security_event_days",
    field: "securityEventRetentionDays",
    default: 365,
    min: 30,
    max: 3650,
    unit: SettingUnit::Days,
    per_account: false,
};
/// How long the admin log is kept, in days.
pub const ADMIN_AUDIT_RETENTION_DAYS: NumericSetting = NumericSetting {
    key: "server.retention.admin_audit_days",
    field: "adminAuditRetentionDays",
    default: 730,
    min: 90,
    max: 3650,
    unit: SettingUnit::Days,
    per_account: false,
};
/// How long a session that ended (signed out, ended elsewhere, or expired)
/// is kept, with its sealed browser, in days (A10).
pub const SESSION_RECORD_GRACE_DAYS: NumericSetting = NumericSetting {
    key: "server.retention.session_record_days",
    field: "sessionRecordGraceDays",
    default: 30,
    min: 1,
    max: 365,
    unit: SettingUnit::Days,
    per_account: false,
};
/// How long an account asked to be deleted waits, closing, before it is
/// deleted, in days (A5). Its owner can keep it until then.
pub const ACCOUNT_CLOSING_DAYS: NumericSetting = NumericSetting {
    key: "account.closing_days",
    field: "accountClosingDays",
    default: 14,
    min: 1,
    max: 90,
    unit: SettingUnit::Days,
    per_account: false,
};
/// How long the destruction log keeps a row, in days (A7): longer than any
/// backup is kept, so a restore can replay it.
pub const DESTRUCTION_EVENT_RETENTION_DAYS: NumericSetting = NumericSetting {
    key: "server.retention.destruction_event_days",
    field: "destructionEventRetentionDays",
    default: 1095,
    min: 365,
    max: 3650,
    unit: SettingUnit::Days,
    per_account: false,
};
/// The most security-log events kept per account of each kind (A8): a kind
/// that repeats (a wrong password) can't push out the rare ones (a password
/// change, a recovery).
pub const SECURITY_EVENTS_KEPT_PER_KIND: NumericSetting = NumericSetting {
    key: "server.retention.security_events_per_kind",
    field: "securityEventsKeptPerKind",
    default: 100,
    min: 10,
    max: 1000,
    unit: SettingUnit::Count,
    per_account: false,
};
/// A failed sign-in (or an admin's view) within this many seconds of the same
/// kind's last one is counted into it instead of a row of its own (A8).
pub const SECURITY_EVENT_FOLD_SECONDS: NumericSetting = NumericSetting {
    key: "server.security_event_fold_seconds",
    field: "securityEventFoldSeconds",
    default: 600,
    min: 60,
    max: 86400,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// How long a finished held send (undo send, scheduled) is kept, its sealed
/// outcome with it, before it goes (A2: what names correspondents goes when
/// it has done its job).
pub const MAIL_OUTBOX_KEEP_SECONDS: NumericSetting = NumericSetting {
    key: "server.retention.mail_outbox_seconds",
    field: "mailOutboxKeepSeconds",
    default: 86400,
    min: 600,
    max: 30 * 86400,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// How long a Chat send record (the send id that makes a retried send land
/// once) is kept, in days; 0 keeps them.
pub const CHAT_SEND_RETENTION_DAYS: NumericSetting = NumericSetting {
    key: "chat.send_retention_days",
    field: "chatSendRetentionDays",
    default: 30,
    min: 0,
    max: 3650,
    unit: SettingUnit::Days,
    per_account: false,
};
pub const PRIVACY_SETTINGS: [NumericSetting; 10] = [
    KEY_BACKUP_KEEP_DAYS,
    SECURITY_EVENT_RETENTION_DAYS,
    SECURITY_EVENTS_KEPT_PER_KIND,
    SECURITY_EVENT_FOLD_SECONDS,
    ADMIN_AUDIT_RETENTION_DAYS,
    SESSION_RECORD_GRACE_DAYS,
    ACCOUNT_CLOSING_DAYS,
    DESTRUCTION_EVENT_RETENTION_DAYS,
    MAIL_OUTBOX_KEEP_SECONDS,
    CHAT_SEND_RETENTION_DAYS,
];

/// How long a sign-in lasts without being used, in days: each refresh of
/// its token moves its end this far ahead (the web apps' refresh cookie
/// lasts as long). A change applies to each session at its next refresh.
pub const SESSION_TTL_DAYS: NumericSetting = NumericSetting {
    key: "account.session_ttl_days",
    field: "sessionTtlDays",
    default: 30,
    min: 1,
    max: 365,
    unit: SettingUnit::Days,
    per_account: true,
};
/// How long a browser or program an account signed in from stays known to
/// it without signing in again, in days (`crate::auth_check`: a known client
/// isn't held to the account's unknown-client sign-in limits).
pub const KNOWN_CLIENT_DAYS: NumericSetting = NumericSetting {
    key: "account.known_client_days",
    field: "knownClientDays",
    default: 90,
    min: 1,
    max: 400,
    unit: SettingUnit::Days,
    per_account: true,
};
pub const SESSION_SETTINGS: [NumericSetting; 2] = [SESSION_TTL_DAYS, KNOWN_CLIENT_DAYS];

pub const TWO_FACTOR_SETTINGS: [NumericSetting; 4] = [
    TWO_FACTOR_RECOVERY_CODES,
    TOTP_SKEW_STEPS,
    SECURITY_KEYS_PER_ACCOUNT,
    WEBAUTHN_CEREMONY_SECONDS,
];

const KIB: i64 = 1024;
const MIB: i64 = 1024 * KIB;
const GIB: i64 = 1024 * MIB;
const TIB: i64 = 1024 * GIB;

/// Drive's upload limits and streaming (docs/plans/drive-block-format.md §7).
/// The largest file one upload stores, in ciphertext bytes. A block-format
/// object has at most 2^20 blocks of 4 MiB, so 4 TiB is the ceiling.
pub const DRIVE_UPLOAD_MAX_BYTES: NumericSetting = NumericSetting {
    key: "drive.upload_max_bytes",
    field: "driveUploadMaxBytes",
    default: 10 * GIB,
    min: MIB,
    max: 4 * TIB,
    unit: SettingUnit::Bytes,
    per_account: true,
};
/// The largest saved version (an editor's snapshot or a new upload of a
/// file), in ciphertext bytes.
pub const DRIVE_VERSION_MAX_BYTES: NumericSetting = NumericSetting {
    key: "drive.version_max_bytes",
    field: "driveVersionMaxBytes",
    default: 2 * GIB,
    min: MIB,
    max: 4 * TIB,
    unit: SettingUnit::Bytes,
    per_account: true,
};
/// The largest file a player streams rather than downloads first; 0 never
/// streams. Above the upload limit it changes nothing.
pub const DRIVE_STREAM_MAX_BYTES: NumericSetting = NumericSetting {
    key: "drive.stream_max_bytes",
    field: "driveStreamMaxBytes",
    default: 10 * GIB,
    min: 0,
    max: 4 * TIB,
    unit: SettingUnit::Bytes,
    per_account: true,
};
/// Verified blocks one stream keeps (2 on iOS, where the client takes one
/// fewer).
pub const DRIVE_STREAM_CACHE_BLOCKS: NumericSetting = NumericSetting {
    key: "drive.stream_cache_blocks",
    field: "driveStreamCacheBlocks",
    default: 3,
    min: 1,
    max: 16,
    unit: SettingUnit::Count,
    per_account: true,
};
/// Blocks a stream reads ahead of the one playing.
pub const DRIVE_STREAM_READAHEAD_BLOCKS: NumericSetting = NumericSetting {
    key: "drive.stream_readahead_blocks",
    field: "driveStreamReadaheadBlocks",
    default: 1,
    min: 0,
    max: 4,
    unit: SettingUnit::Count,
    per_account: true,
};
/// Streams one tab plays at once.
pub const DRIVE_STREAM_MAX_CONCURRENT: NumericSetting = NumericSetting {
    key: "drive.stream_max_concurrent",
    field: "driveStreamMaxConcurrent",
    default: 3,
    min: 1,
    max: 8,
    unit: SettingUnit::Count,
    per_account: true,
};
/// The most bytes one ranged answer carries, and so the federated part
/// size. At least one sealed block (4 MiB and its 40 bytes), which a reader
/// fetches in one request; the default holds one with room to spare.
pub const DRIVE_STREAM_RESPONSE_MAX_BYTES: NumericSetting = NumericSetting {
    key: "drive.stream_response_max_bytes",
    field: "driveStreamResponseMaxBytes",
    default: 5 * MIB,
    min: 4 * MIB + 512 * KIB,
    max: 16 * MIB,
    unit: SettingUnit::Bytes,
    per_account: false,
};
/// Without a service worker, the largest file a player loads whole into
/// memory instead.
pub const DRIVE_STREAM_BLOB_FALLBACK_MAX_BYTES: NumericSetting = NumericSetting {
    key: "drive.stream_blob_fallback_max_bytes",
    field: "driveStreamBlobFallbackMaxBytes",
    default: GIB,
    min: 0,
    max: 4 * GIB,
    unit: SettingUnit::Bytes,
    per_account: true,
};
/// How old an incomplete multipart upload no upload row names gets before
/// the sweep aborts it, freeing its parts (an abort that failed after its
/// row was removed leaves one behind).
pub const STORAGE_INCOMPLETE_MULTIPART_MAX_AGE_SECONDS: NumericSetting = NumericSetting {
    key: "server.storage.incomplete_multipart_max_age_seconds",
    field: "storageIncompleteMultipartMaxAgeSeconds",
    default: 24 * 3600,
    min: 3600,
    max: 30 * 24 * 3600,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// How long an item stays in the trash before the hourly sweep deletes it
/// for good, in days; 0 keeps the trash until its owner empties it.
pub const DRIVE_TRASH_RETENTION_DAYS: NumericSetting = NumericSetting {
    key: "drive.trash_retention_days",
    field: "driveTrashRetentionDays",
    default: 30,
    min: 0,
    max: 3650,
    unit: SettingUnit::Days,
    per_account: false,
};
/// The furthest ahead a public link's expiry may be set, in days
/// (docs/plans/drive-link-password.md). 0, the first value, sets no cap and
/// allows links that never expire, as Proton does; any other value also
/// makes every link expire: one made without an expiry gets the furthest,
/// and an expiry can't be taken off. It applies to links made or changed
/// from then on; existing links keep theirs until their owner changes them.
pub const DRIVE_PUBLIC_LINK_MAX_EXPIRY_DAYS: NumericSetting = NumericSetting {
    key: "drive.public_link_max_expiry_days",
    field: "drivePublicLinkMaxExpiryDays",
    default: 0,
    min: 0,
    max: 36_600,
    unit: SettingUnit::Days,
    per_account: false,
};
/// The longest public link password, in characters (Proton's is 50). At
/// most a quarter of what the sealed owner copy holds
/// (`kutup_crypto::link_password::MAX_PASSWORD_BYTES`), four bytes a
/// character.
pub const DRIVE_PUBLIC_LINK_PASSWORD_MAX_CHARS: NumericSetting = NumericSetting {
    key: "drive.public_link_password_max_chars",
    field: "drivePublicLinkPasswordMaxChars",
    default: 50,
    min: 1,
    max: (kutup_crypto::link_password::MAX_PASSWORD_BYTES / 4) as i64,
    unit: SettingUnit::Count,
    per_account: false,
};
/// How long a right PIN (or password) keeps Photos' Hidden open in a tab
/// (docs/plans/account-pin.md; Ente's five minutes): 0 asks every time.
pub const PHOTOS_HIDDEN_UNLOCK_SECONDS: NumericSetting = NumericSetting {
    key: "photos.hidden_unlock_seconds",
    field: "photosHiddenUnlockSeconds",
    default: 300,
    min: 0,
    max: 86_400,
    unit: SettingUnit::Seconds,
    per_account: true,
};
pub const DRIVE_SETTINGS: [NumericSetting; 13] = [
    PHOTOS_HIDDEN_UNLOCK_SECONDS,
    DRIVE_TRASH_RETENTION_DAYS,
    DRIVE_PUBLIC_LINK_MAX_EXPIRY_DAYS,
    DRIVE_PUBLIC_LINK_PASSWORD_MAX_CHARS,
    DRIVE_UPLOAD_MAX_BYTES,
    DRIVE_VERSION_MAX_BYTES,
    DRIVE_STREAM_MAX_BYTES,
    DRIVE_STREAM_CACHE_BLOCKS,
    DRIVE_STREAM_READAHEAD_BLOCKS,
    DRIVE_STREAM_MAX_CONCURRENT,
    DRIVE_STREAM_RESPONSE_MAX_BYTES,
    DRIVE_STREAM_BLOB_FALLBACK_MAX_BYTES,
    STORAGE_INCOMPLETE_MULTIPART_MAX_AGE_SECONDS,
];

/// The federation outbox's backoff (docs/plans/federation-outbox.md): the
/// first wait after a failed try, in seconds, doubling each time.
pub const FEDERATION_RETRY_BASE_SECONDS: NumericSetting = NumericSetting {
    key: "server.federation_retry_base_seconds",
    field: "federationRetryBaseSeconds",
    default: 2,
    min: 1,
    max: 60,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// The longest wait between tries of one delivery, in seconds.
pub const FEDERATION_RETRY_MAX_SECONDS: NumericSetting = NumericSetting {
    key: "server.federation_retry_max_seconds",
    field: "federationRetryMaxSeconds",
    default: 300,
    min: 10,
    max: 21_600,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// How long a delivery waits for a peer that can't take it yet (an older
/// server) before it is tried again, in seconds; order per destination is
/// kept meanwhile.
pub const FEDERATION_PEER_UPGRADE_SECONDS: NumericSetting = NumericSetting {
    key: "server.federation_peer_upgrade_seconds",
    field: "federationPeerUpgradeSeconds",
    default: 3600,
    min: 60,
    max: 86_400,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// How often the federation worker looks for deliveries that are due, in
/// seconds.
pub const FEDERATION_WORKER_SECONDS: NumericSetting = NumericSetting {
    key: "server.federation_worker_seconds",
    field: "federationWorkerSeconds",
    default: 5,
    min: 1,
    max: 60,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// The destinations the worker tries per kind on each look: one head each.
pub const FEDERATION_HEADS_PER_TICK: NumericSetting = NumericSetting {
    key: "server.federation_heads_per_tick",
    field: "federationHeadsPerTick",
    default: 100,
    min: 1,
    max: 1000,
    unit: SettingUnit::Count,
    per_account: false,
};
/// How long settled deliveries and the answers given to peers are kept, in
/// days. Each stream's high-water mark stays, so a replay older than this is
/// still known as answered.
pub const FEDERATION_RECORD_DAYS: NumericSetting = NumericSetting {
    key: "server.federation_record_days",
    field: "federationRecordDays",
    default: 30,
    min: 1,
    max: 365,
    unit: SettingUnit::Days,
    per_account: false,
};
/// How long a rename announce is tried before it is given up, in days (the
/// peer then learns of the rename at its next lookup).
pub const FEDERATION_ANNOUNCE_DAYS: NumericSetting = NumericSetting {
    key: "server.federation_announce_days",
    field: "federationAnnounceDays",
    default: 7,
    min: 1,
    max: 90,
    unit: SettingUnit::Days,
    per_account: false,
};
/// Renames are announced to the peers this server has been in touch with in
/// this many days.
pub const FEDERATION_ANNOUNCE_PEER_DAYS: NumericSetting = NumericSetting {
    key: "server.federation_announce_peer_days",
    field: "federationAnnouncePeerDays",
    default: 90,
    min: 1,
    max: 3650,
    unit: SettingUnit::Days,
    per_account: false,
};
/// How long a chat attachment waits for the recipient's server to store its
/// copy before the client shows it as not delivered, in seconds (the
/// client's attachment-send job; at most an offer's 30-day expiry). Clients
/// are given at most `federationRecordDays` of it: a repeat must still find
/// the origin's record of its operation.
pub const CHAT_ATTACHMENT_SEND_LIFETIME_SECONDS: NumericSetting = NumericSetting {
    key: "chat.attachment_send_lifetime_seconds",
    field: "chatAttachmentSendLifetimeSeconds",
    default: 86_400,
    min: 600,
    max: 30 * 86_400,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// The most keys one mail address's signed list may hold (current and older
/// ones kept to decrypt): the working limit. The key-list format reads up
/// to `kutup_crypto::mail_key::MAX_LIST_KEYS`, so raising this needs no
/// client update (docs/plans/format-evolution.md, mail key list row).
pub const MAIL_KEYS_PER_ADDRESS: NumericSetting = NumericSetting {
    key: "mail.keys_per_address",
    field: "mailKeysPerAddress",
    default: kutup_crypto::mail_key::MAX_KEYS_PER_ADDRESS as i64,
    min: 2,
    max: kutup_crypto::mail_key::MAX_LIST_KEYS as i64,
    unit: SettingUnit::Count,
    per_account: false,
};
pub const MAIL_SETTINGS: [NumericSetting; 1] = [MAIL_KEYS_PER_ADDRESS];

/// The weakest key derivation Kutup Pass lets a vault be set to
/// (docs/plans/pass-gaps-2.md, P2). A vault already below them still opens,
/// with a warning and an offer to strengthen it. The maxima are the Pass
/// core's (`kutup_pass::edit::MAX_*`), the most any device is asked to do.
pub const PASS_ARGON2_MIN_MEMORY_MIB: NumericSetting = NumericSetting {
    key: "pass.argon2_min_memory_mib",
    field: "passArgon2MinMemoryMib",
    default: 64,
    min: 1,
    max: 2048,
    unit: SettingUnit::Count,
    per_account: false,
};
pub const PASS_ARGON2_MIN_ITERATIONS: NumericSetting = NumericSetting {
    key: "pass.argon2_min_iterations",
    field: "passArgon2MinIterations",
    default: 2,
    min: 1,
    max: 10_000,
    unit: SettingUnit::Count,
    per_account: false,
};
pub const PASS_AES_KDF_MIN_ROUNDS: NumericSetting = NumericSetting {
    key: "pass.aes_kdf_min_rounds",
    field: "passAesKdfMinRounds",
    default: 100_000,
    min: 1,
    max: 1_000_000_000,
    unit: SettingUnit::Count,
    per_account: false,
};
pub const PASS_SETTINGS: [NumericSetting; 3] = [
    PASS_ARGON2_MIN_MEMORY_MIB,
    PASS_ARGON2_MIN_ITERATIONS,
    PASS_AES_KDF_MIN_ROUNDS,
];

/// The account-records store (docs/plans/account-records.md): the most
/// records one account keeps in a scope, per scope (a single-record scope
/// has none), and how the store pages and forgets.
pub const ACCOUNT_RECORDS_PASS_SECRETS: NumericSetting = NumericSetting {
    key: "pass.records.secrets",
    field: "accountRecordsPassSecrets",
    default: 1000,
    min: 1,
    max: 100_000,
    unit: SettingUnit::Count,
    per_account: true,
};
pub const ACCOUNT_RECORDS_CHAT_GROUPS: NumericSetting = NumericSetting {
    key: "chat.records.groups",
    field: "accountRecordsChatGroups",
    default: 1024,
    min: 1,
    max: 100_000,
    unit: SettingUnit::Count,
    per_account: true,
};
pub const ACCOUNT_RECORDS_CHAT_CONTACTS: NumericSetting = NumericSetting {
    key: "chat.records.contacts",
    field: "accountRecordsChatContacts",
    default: 10_000,
    min: 1,
    max: 100_000,
    unit: SettingUnit::Count,
    per_account: true,
};
/// The library is one record: a device's first write that raced another's
/// is refused by the head and redone on the record that landed.
pub const ACCOUNT_RECORDS_PHOTOS_LIBRARY: NumericSetting = NumericSetting {
    key: "photos.records.library",
    field: "accountRecordsPhotosLibrary",
    default: 1,
    min: 1,
    max: 16,
    unit: SettingUnit::Count,
    per_account: true,
};
/// One per attachment the account sent or received (its newest state).
pub const ACCOUNT_RECORDS_CHAT_ATTACHMENTS: NumericSetting = NumericSetting {
    key: "chat.records.attachments",
    field: "accountRecordsChatAttachments",
    default: 100_000,
    min: 1,
    max: 1_000_000,
    unit: SettingUnit::Count,
    per_account: true,
};
pub const ACCOUNT_RECORDS_CONTACT_GROUPS: NumericSetting = NumericSetting {
    key: "mail.records.contact_groups",
    field: "accountRecordsContactGroups",
    default: 200,
    min: 1,
    max: 10_000,
    unit: SettingUnit::Count,
    per_account: true,
};
/// One record per calendar the account belongs to.
pub const ACCOUNT_RECORDS_CALENDAR_SETTINGS: NumericSetting = NumericSetting {
    key: "calendar.records.settings",
    field: "accountRecordsCalendarSettings",
    default: 500,
    min: 1,
    max: 10_000,
    unit: SettingUnit::Count,
    per_account: true,
};
/// The meetings an account's list keeps; a device adding one past it
/// removes the oldest in the same batch.
pub const ACCOUNT_RECORDS_JOINED_MEETINGS: NumericSetting = NumericSetting {
    key: "chat.records.joined_meetings",
    field: "accountRecordsJoinedMeetings",
    default: 100,
    min: 1,
    max: 10_000,
    unit: SettingUnit::Count,
    per_account: true,
};
/// The most puts and deletes one batch carries.
pub const ACCOUNT_RECORDS_BATCH_ITEMS: NumericSetting = NumericSetting {
    key: "account.records.batch_items",
    field: "accountRecordsBatchItems",
    default: 256,
    min: 1,
    max: 1000,
    unit: SettingUnit::Count,
    per_account: false,
};
/// The most changes one page of a scope's feed carries.
pub const ACCOUNT_RECORDS_PAGE: NumericSetting = NumericSetting {
    key: "account.records.page",
    field: "accountRecordsPage",
    default: 500,
    min: 10,
    max: 5000,
    unit: SettingUnit::Count,
    per_account: false,
};
/// How long a deleted record's tombstone is kept: a device that last synced
/// longer ago than this reads its scopes again from the start.
pub const ACCOUNT_RECORDS_TOMBSTONE_DAYS: NumericSetting = NumericSetting {
    key: "account.records.tombstone_days",
    field: "accountRecordsTombstoneDays",
    default: 90,
    min: 1,
    max: 3650,
    unit: SettingUnit::Days,
    per_account: false,
};
pub const ACCOUNT_RECORDS_SETTINGS: [NumericSetting; 11] = [
    ACCOUNT_RECORDS_PASS_SECRETS,
    ACCOUNT_RECORDS_CHAT_GROUPS,
    ACCOUNT_RECORDS_CHAT_CONTACTS,
    ACCOUNT_RECORDS_PHOTOS_LIBRARY,
    ACCOUNT_RECORDS_CHAT_ATTACHMENTS,
    ACCOUNT_RECORDS_CONTACT_GROUPS,
    ACCOUNT_RECORDS_CALENDAR_SETTINGS,
    ACCOUNT_RECORDS_JOINED_MEETINGS,
    ACCOUNT_RECORDS_BATCH_ITEMS,
    ACCOUNT_RECORDS_PAGE,
    ACCOUNT_RECORDS_TOMBSTONE_DAYS,
];

pub const FEDERATION_SETTINGS: [NumericSetting; 9] = [
    FEDERATION_RETRY_BASE_SECONDS,
    FEDERATION_RETRY_MAX_SECONDS,
    FEDERATION_PEER_UPGRADE_SECONDS,
    FEDERATION_WORKER_SECONDS,
    FEDERATION_HEADS_PER_TICK,
    FEDERATION_RECORD_DAYS,
    FEDERATION_ANNOUNCE_DAYS,
    FEDERATION_ANNOUNCE_PEER_DAYS,
    CHAT_ATTACHMENT_SEND_LIFETIME_SECONDS,
];

/// Backups and health (docs/plans/restore-drill-and-alerting.md). How long
/// a deleted blob stays in the object store before it is purged, in
/// seconds: at least the backup interval plus a margin, so a database dump
/// restored from before a delete never names a purged blob. The first value
/// is two days, for nightly backups.
pub const STORAGE_DELETED_BLOB_RETENTION_SECONDS: NumericSetting = NumericSetting {
    key: "server.storage.deleted_blob_retention_seconds",
    field: "storageDeletedBlobRetentionSeconds",
    default: 2 * 86_400,
    min: 0,
    max: 90 * 86_400,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// How often deleted blobs past their wait are purged, in seconds.
pub const STORAGE_DELETED_BLOB_SWEEP_SECONDS: NumericSetting = NumericSetting {
    key: "server.storage.deleted_blob_sweep_seconds",
    field: "storageDeletedBlobSweepSeconds",
    default: 300,
    min: 1,
    max: 86_400,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// The oldest the newest backup (database, and mail where mail is on) may
/// be before `/api/health/ready` reports it, in seconds; 0 leaves backups
/// out of the check. Two days: two nightly runs.
pub const HEALTH_BACKUP_MAX_AGE_SECONDS: NumericSetting = NumericSetting {
    key: "server.health.backup_max_age_seconds",
    field: "healthBackupMaxAgeSeconds",
    default: 2 * 86_400,
    min: 0,
    max: 30 * 86_400,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// What a background job gets beyond twice its interval before
/// `/api/health/ready` reports it late, in seconds.
pub const HEALTH_JOB_GRACE_SECONDS: NumericSetting = NumericSetting {
    key: "server.health.job_grace_seconds",
    field: "healthJobGraceSeconds",
    default: 600,
    min: 0,
    max: 86_400,
    unit: SettingUnit::Seconds,
    per_account: false,
};
/// How long each `/api/health/ready` probe of the object store and the mail
/// server may take, in seconds.
pub const HEALTH_PROBE_TIMEOUT_SECONDS: NumericSetting = NumericSetting {
    key: "server.health.probe_timeout_seconds",
    field: "healthProbeTimeoutSeconds",
    default: 5,
    min: 1,
    max: 60,
    unit: SettingUnit::Seconds,
    per_account: false,
};
pub const BACKUP_SETTINGS: [NumericSetting; 5] = [
    STORAGE_DELETED_BLOB_RETENTION_SECONDS,
    STORAGE_DELETED_BLOB_SWEEP_SECONDS,
    HEALTH_BACKUP_MAX_AGE_SECONDS,
    HEALTH_JOB_GRACE_SECONDS,
    HEALTH_PROBE_TIMEOUT_SECONDS,
];

/// Every whole-number setting `/api/v1/admin/settings` lists by field.
pub fn numeric_settings() -> impl Iterator<Item = &'static NumericSetting> {
    registry().map(|(_, setting)| setting)
}

/// Every whole-number setting with its Server settings section: the
/// registry `GET /api/v1/admin/settings/registry` lists.
pub fn registry() -> impl Iterator<Item = (SettingSection, &'static NumericSetting)> {
    let section = |section: SettingSection, settings: &'static [NumericSetting]| {
        settings.iter().map(move |setting| (section, setting))
    };
    section(SettingSection::ChatMulti, &CHAT_MULTI_SETTINGS)
        .chain(section(SettingSection::Calendar, &CALENDAR_SETTINGS))
        .chain(section(SettingSection::ChatLinking, &DEVICE_SETTINGS))
        .chain(section(
            SettingSection::ChatLinking,
            &CHAT_IDENTITY_SETTINGS,
        ))
        .chain(section(SettingSection::TwoFactor, &TWO_FACTOR_SETTINGS))
        .chain(section(SettingSection::Drive, &DRIVE_SETTINGS))
        .chain(section(SettingSection::Federation, &FEDERATION_SETTINGS))
        .chain(section(SettingSection::Privacy, &PRIVACY_SETTINGS))
        .chain(section(SettingSection::Backups, &BACKUP_SETTINGS))
        .chain(section(SettingSection::Mail, &MAIL_SETTINGS))
        .chain(section(SettingSection::Pass, &PASS_SETTINGS))
        .chain(section(
            SettingSection::AccountRecords,
            &ACCOUNT_RECORDS_SETTINGS,
        ))
        .chain(section(SettingSection::Sessions, &SESSION_SETTINGS))
}

/// The multi-recipient limits now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultiLimits {
    pub max_message_bytes: i64,
    pub base_bytes: i64,
    pub max_recipients: i64,
    pub ip_bytes_per_min: i64,
    pub per_recipient_per_min: i64,
    pub per_token_per_min: i64,
    pub origin_requests_per_min: i64,
    pub origin_bytes_per_min: i64,
}

pub async fn chat_multi_limits(pool: &PgPool) -> Result<MultiLimits, sqlx::Error> {
    Ok(MultiLimits {
        max_message_bytes: CHAT_MULTI_MAX_MESSAGE_BYTES.load(pool).await?,
        base_bytes: CHAT_MULTI_BASE_BYTES.load(pool).await?,
        max_recipients: CHAT_MULTI_MAX_RECIPIENTS.load(pool).await?,
        ip_bytes_per_min: CHAT_MULTI_IP_BYTES_PER_MIN.load(pool).await?,
        per_recipient_per_min: CHAT_MULTI_PER_RECIPIENT_PER_MIN.load(pool).await?,
        per_token_per_min: CHAT_MULTI_PER_TOKEN_PER_MIN.load(pool).await?,
        origin_requests_per_min: CHAT_MULTI_ORIGIN_REQUESTS_PER_MIN.load(pool).await?,
        origin_bytes_per_min: CHAT_MULTI_ORIGIN_BYTES_PER_MIN.load(pool).await?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_holds_keep_receiving_within_the_hold() {
        assert_eq!(validate_name_holds(180, 90), Ok((180, 90)));
        assert_eq!(validate_name_holds(30, 0), Ok((30, 0)));
        assert!(validate_name_holds(29, 0).is_err());
        assert!(validate_name_holds(180, 181).is_err());
        assert!(validate_name_holds(3651, 90).is_err());
    }

    #[test]
    fn group_avatar_limits_hold_together() {
        let ok = AvatarLimits::DEFAULT;
        assert_eq!(ok.validate(), Ok(ok));
        for length in [8_233, 16_425, 32_809, 41_001] {
            let limits = AvatarLimits {
                max_bytes: length,
                storage_bytes: 2 * length,
                ..ok
            };
            assert_eq!(limits.validate(), Ok(limits));
        }
        let bad = |change: fn(&mut AvatarLimits)| {
            let mut limits = ok;
            change(&mut limits);
            limits.validate().is_err()
        };
        assert!(bad(|l| l.max_bytes = 40_000));
        // Room for a swap: twice the largest.
        assert!(bad(|l| l.storage_bytes = 41_001 + 8_233));
        assert!(bad(
            |l| l.storage_bytes = AvatarLimits::MAX_STORAGE_BYTES + 1
        ));
        assert!(bad(|l| l.pending_seconds = 59));
        assert!(bad(|l| l.pending_seconds = 7 * 24 * 3600 + 1));
        let small = AvatarLimits {
            max_bytes: 8_233,
            storage_bytes: 16_466,
            pending_seconds: 60,
        };
        assert_eq!(small.validate(), Ok(small));
    }

    #[test]
    fn multi_settings_hold_their_ranges_and_firsts() {
        for &setting in numeric_settings() {
            assert_eq!(
                setting.validate(setting.default),
                Ok(setting.default),
                "{setting:?}"
            );
            assert!(setting.validate(setting.min - 1).is_err());
            assert!(setting.validate(setting.max + 1).is_err());
        }
        let fields: std::collections::BTreeSet<_> = numeric_settings().map(|s| s.field).collect();
        assert_eq!(fields.len(), numeric_settings().count(), "one field each");
    }

    #[test]
    fn link_joins_are_positive_and_bounded() {
        assert_eq!(validate_chat_group_link_joins(1), Ok(1));
        assert_eq!(validate_chat_group_link_joins(120), Ok(120));
        assert_eq!(
            validate_chat_group_link_joins(MAX_LINK_JOINS_PER_MIN),
            Ok(MAX_LINK_JOINS_PER_MIN)
        );
        assert!(validate_chat_group_link_joins(0).is_err());
        assert!(validate_chat_group_link_joins(MAX_LINK_JOINS_PER_MIN + 1).is_err());
    }

    #[test]
    fn a_pass_vault_upload_limit_stays_within_its_bounds() {
        assert!(validate_pass_vault_max_bytes(PASS_VAULT_MAX_BYTES_DEFAULT).is_ok());
        assert!(validate_pass_vault_max_bytes(1024 * 1024).is_ok());
        assert!(validate_pass_vault_max_bytes(1024 * 1024 - 1).is_err());
        assert!(validate_pass_vault_max_bytes(1024 * 1024 * 1024 + 1).is_err());
    }

    #[test]
    fn version_retention_choices_are_an_ascending_list_within_bounds() {
        let first = DRIVE_VERSION_RETENTION_CHOICES_DEFAULT;
        assert_eq!(validate_version_retention_choices(&first).unwrap(), first);
        assert_eq!(
            version_retention_choices_value(&first),
            "7,30,90,180,365,3650"
        );
        assert!(validate_version_retention_choices(&[1]).is_ok());
        assert!(validate_version_retention_choices(&[MAX_VERSION_RETENTION_DAYS]).is_ok());
        assert!(validate_version_retention_choices(&[]).is_err());
        assert!(validate_version_retention_choices(&[0, 30]).is_err());
        assert!(validate_version_retention_choices(&[MAX_VERSION_RETENTION_DAYS + 1]).is_err());
        assert!(validate_version_retention_choices(&[30, 7]).is_err());
        assert!(validate_version_retention_choices(&[30, 30]).is_err());
        assert!(validate_version_retention_choices(&[1; 21]).is_err());
    }

    #[test]
    fn delivery_retention_bounds_are_closed() {
        assert_eq!(validate_chat_delivery_retention_days(0), Ok(0));
        assert_eq!(validate_chat_delivery_retention_days(30), Ok(30));
        assert_eq!(
            validate_chat_delivery_retention_days(MAX_CHAT_DELIVERY_RETENTION_DAYS),
            Ok(MAX_CHAT_DELIVERY_RETENTION_DAYS)
        );
        assert!(validate_chat_delivery_retention_days(-1).is_err());
        assert!(
            validate_chat_delivery_retention_days(MAX_CHAT_DELIVERY_RETENTION_DAYS + 1).is_err()
        );
    }

    #[test]
    fn an_accounts_own_value_then_the_sites_then_the_default() {
        let setting = DRIVE_UPLOAD_MAX_BYTES;
        assert_eq!(
            setting.source(Some(5 * MIB), Some((8 * MIB).to_string())),
            (5 * MIB, ValueSource::Account)
        );
        assert_eq!(
            setting.source(None, Some((8 * MIB).to_string())),
            (8 * MIB, ValueSource::Site)
        );
        assert_eq!(
            setting.source(None, None),
            (setting.default, ValueSource::Default)
        );
        // Out of range, or not a number, at any step: the next one.
        assert_eq!(
            setting.source(Some(1), Some((8 * MIB).to_string())),
            (8 * MIB, ValueSource::Site)
        );
        assert_eq!(
            setting.source(Some(1), Some("lots".into())),
            (setting.default, ValueSource::Default)
        );
    }

    /// `load` (the site's value) refuses a setting that limits one account,
    /// before any query: its reads are `load_for` or, saying so, `load_site`.
    #[tokio::test]
    #[should_panic(expected = "limits one account")]
    async fn load_refuses_a_per_account_setting() {
        let pool = sqlx::PgPool::connect_lazy("postgres://unused@127.0.0.1:1/unused").unwrap();
        let _ = DRIVE_UPLOAD_MAX_BYTES.load(&pool).await;
    }

    #[test]
    fn the_registry_lists_every_setting_once() {
        let keys: Vec<&str> = numeric_settings().map(|setting| setting.key).collect();
        let fields: std::collections::HashSet<&str> =
            numeric_settings().map(|setting| setting.field).collect();
        let unique: std::collections::HashSet<&str> = keys.iter().copied().collect();
        assert_eq!(unique.len(), keys.len(), "a key twice");
        assert_eq!(fields.len(), keys.len(), "a field twice");
        assert!(numeric_settings().all(|s| (s.min..=s.max).contains(&s.default)));
        // The range answers' part size is a transport parameter: site-only.
        const { assert!(!DRIVE_STREAM_RESPONSE_MAX_BYTES.per_account) };
    }

    /// Every key, the registry's and the others, is `<namespace>.<name>`.
    #[test]
    fn every_key_is_namespaced() {
        let others = [
            MAIL_OUTSIDE_SENDING,
            CHAT_MAILBOX_RETENTION_DAYS,
            CHAT_MEDIA_DELIVERY_RETENTION_DAYS,
            NAME_HOLD_DAYS,
            OLD_ADDRESS_RECEIVE_DAYS,
            CHAT_GROUP_LINK_JOINS_PER_RELAY_GROUP,
            CHAT_GROUP_LINK_JOINS_PER_RELAY,
            PASS_VAULT_MAX_BYTES,
            DRIVE_VERSION_RETENTION_CHOICES,
            CHAT_GROUP_AVATAR_MAX_BYTES,
            CHAT_GROUP_AVATAR_STORAGE_BYTES,
            CHAT_GROUP_AVATAR_PENDING_SECONDS,
            crate::registration::MODE_SETTING,
            crate::public_sharing::SETTING,
            crate::federation_switch::DEFAULT_SETTING,
            crate::storage_pool::DEFAULT_QUOTA_SETTING,
            crate::entitlements::STORAGE_QUOTA,
            crate::entitlements::PUBLIC_SHARING,
            crate::entitlements::FEDERATION,
            crate::mail::domains::settings::MODE_KEY,
            crate::mail::domains::sweep::UNTAGGED_FINGERPRINT,
            crate::mail::domains::sweep::UNTAGGED_CHANGED_AT,
        ];
        let keys = numeric_settings()
            .map(|setting| setting.key)
            .chain(crate::ratelimit::SPECS.iter().map(|spec| spec.key))
            .chain(
                crate::mail::domains::settings::KEYS
                    .iter()
                    .map(|(key, _, _)| *key),
            )
            .chain(others);
        for key in keys {
            let (namespace, name) = key.split_once('.').unwrap_or_default();
            assert!(NAMESPACES.contains(&namespace), "{key}");
            assert!(
                !name.is_empty()
                    && name.bytes().all(|b| b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || b == b'_'
                        || b == b'.'),
                "{key}"
            );
        }
    }

    /// A stored row this server doesn't know, under any namespace (a newer
    /// server's, the enterprise fork's), is kept and ignored: a setting's
    /// value comes from its own key only.
    #[test]
    fn unknown_keys_are_ignored() {
        let stored: std::collections::HashMap<String, String> = [
            ("enterprise.billing_plan", "gold"),
            ("drive.not_yet_known", "7"),
            ("drive.upload_max_bytes", "8388608"),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
        let setting = DRIVE_UPLOAD_MAX_BYTES;
        assert_eq!(
            setting.source(None, stored.get(setting.key).cloned()),
            (8 * MIB, ValueSource::Site)
        );
        let mail = crate::mail::domains::settings::Settings::from_stored(&stored);
        assert_eq!(mail, crate::mail::domains::settings::Settings::default());
        // Rate limits read only their own keys (`key = ANY(…)`), so no
        // unknown row reaches them.
    }

    /// A setting that limits one account is read for the account
    /// (`load_for`), or with `load_site` where no account is in hand, never
    /// with `.load(`.
    #[test]
    fn per_account_settings_are_read_for_the_account() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let source = std::fs::read_to_string(root.join("site_settings.rs")).unwrap();
        // Each per-account setting's constant: the `pub const NAME:
        // NumericSetting` its `key: "…"` line belongs to.
        let names: Vec<String> = numeric_settings()
            .filter(|setting| setting.per_account)
            .map(|setting| {
                let at = source
                    .find(&format!("key: \"{}\",", setting.key))
                    .unwrap_or_else(|| panic!("{} is declared here", setting.key));
                let head = &source[..at];
                let start = head.rfind("pub const ").expect("its constant") + "pub const ".len();
                let name = &head[start..];
                assert!(
                    name.contains(": NumericSetting"),
                    "{} is a NumericSetting constant",
                    setting.key
                );
                name[..name.find(':').unwrap()].to_owned()
            })
            .collect();
        let mut found = Vec::new();
        let mut stack = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if !path.extension().is_some_and(|ext| ext == "rs")
                    || path.ends_with("site_settings.rs")
                {
                    continue;
                }
                let text: String = std::fs::read_to_string(&path)
                    .unwrap()
                    .split_whitespace()
                    .collect();
                let file = path
                    .strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                for name in &names {
                    if text.contains(&format!("{name}.load(")) {
                        found.push((file.clone(), name.clone()));
                    }
                }
            }
        }
        found.sort();
        // None: a read without an account says so (`load_site`), and `load`
        // refuses a per-account setting (a debug assertion).
        assert_eq!(found, Vec::<(String, String)>::new());
    }
}
