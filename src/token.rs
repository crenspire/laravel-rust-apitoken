//! Rows of the `personal_access_tokens` table.

use laravel::db::{FromRow, Json, Row};
use laravel::model::Model;
use laravel::str::Uuid;
use laravel::time::{SignedDuration, Timestamp};
use serde::Serialize;

/// The table tokens are stored in, shared with the Laravel Go package.
pub const TABLE: &str = "personal_access_tokens";

/// The ability that grants every ability. Tokens created without abilities get it.
pub const WILDCARD: &str = "*";

/// A personal access token, stored in the `personal_access_tokens` table.
///
/// The token's plain text is never stored: [`hash`](Self::hash) is the SHA-256 hash of its secret,
/// and it never serializes, so a list of tokens may be returned as JSON as is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PersonalAccessToken {
    /// The token's key, the part of the plain text before `|`.
    pub id: i64,
    /// The morph name of the model that owns the token, such as `user`.
    pub tokenable_type: String,
    /// The owner's key, as text.
    pub tokenable_id: String,
    /// Describes the token to its owner, such as `deploy-bot`.
    pub name: String,
    /// The hex SHA-256 hash of the token's secret, in the `token` column.
    #[serde(skip)]
    pub hash: String,
    /// What the token may do. `*` allows everything.
    pub abilities: Vec<String>,
    /// When the token last authenticated a request, at most a minute out of date.
    pub last_used_at: Option<Timestamp>,
    /// When the token stops working, if it has an expiry of its own.
    pub expires_at: Option<Timestamp>,
    /// When the token was created.
    pub created_at: Option<Timestamp>,
    /// When the row was last written.
    pub updated_at: Option<Timestamp>,
}

impl PersonalAccessToken {
    /// Returns whether the token grants `ability`, directly or through `*`.
    #[must_use]
    pub fn can(&self, ability: &str) -> bool {
        self.abilities
            .iter()
            .any(|granted| granted == WILDCARD || granted == ability)
    }

    /// Returns whether the token lacks `ability`.
    #[must_use]
    pub fn cant(&self, ability: &str) -> bool {
        !self.can(ability)
    }

    /// Returns whether the token grants every one of `abilities`.
    #[must_use]
    pub fn can_all<'a>(&self, abilities: impl IntoIterator<Item = &'a str>) -> bool {
        abilities.into_iter().all(|ability| self.can(ability))
    }

    /// Returns whether the token grants at least one of `abilities`. Returns `false` for none.
    #[must_use]
    pub fn can_any<'a>(&self, abilities: impl IntoIterator<Item = &'a str>) -> bool {
        abilities.into_iter().any(|ability| self.can(ability))
    }

    /// Returns whether the token no longer works at `now`: its `expires_at` has passed, or
    /// `lifetime` (see [`ApiTokenConfig::lifetime`](crate::ApiTokenConfig::lifetime)) has passed
    /// since it was created.
    #[must_use]
    pub fn is_expired(&self, now: Timestamp, lifetime: Option<SignedDuration>) -> bool {
        if self.expires_at.is_some_and(|expires_at| now >= expires_at) {
            return true;
        }
        match (lifetime, self.created_at) {
            (Some(lifetime), Some(created_at)) => created_at.checked_add(lifetime).is_ok_and(|end| now >= end),
            _ => false,
        }
    }

    /// Returns whether the token belongs to a model of type `M`, by its morph name.
    #[must_use]
    pub fn belongs_to<M: Model>(&self) -> bool {
        self.tokenable_type == M::META.morph
    }

    /// Returns whether the token isn't stored, such as one built by hand for a job.
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        self.id == 0
    }
}

impl FromRow for PersonalAccessToken {
    fn from_row(row: &Row) -> laravel::Result<Self> {
        let abilities: Json<Vec<String>> = row.try_get("abilities")?;

        Ok(Self {
            id: row.try_get("id")?,
            tokenable_type: row.try_get("tokenable_type")?,
            tokenable_id: tokenable_id(row)?,
            name: row.try_get("name")?,
            hash: row.try_get("token")?,
            abilities: abilities.0,
            last_used_at: row.try_get("last_used_at")?,
            expires_at: row.try_get("expires_at")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

/// Reads `tokenable_id` as text, whichever type `APITOKEN_KEY_TYPE` created it with.
fn tokenable_id(row: &Row) -> laravel::Result<String> {
    if let Ok(key) = row.try_get::<i64>("tokenable_id") {
        return Ok(key.to_string());
    }
    if let Ok(key) = row.try_get::<Uuid>("tokenable_id") {
        return Ok(key.to_string());
    }

    row.try_get("tokenable_id")
}

/// A token just created, with its plain text. The plain text is shown only now: give it to the
/// token's owner, who sends it as `Authorization: Bearer <plain_text>`.
#[derive(Debug, Clone)]
pub struct NewAccessToken {
    /// The stored token.
    pub token: PersonalAccessToken,
    /// `<id>|<prefix><secret>`.
    pub plain_text: String,
}
