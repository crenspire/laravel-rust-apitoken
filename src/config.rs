//! The package's settings.

use std::fmt;
use std::str::FromStr;

use laravel::config::Section;
use laravel::time::SignedDuration;

/// The package's settings, read from the environment. The variables are the same as the Laravel
/// Go package's, so both stacks can share one `personal_access_tokens` table.
///
/// | Variable | Field | Default |
/// | --- | --- | --- |
/// | `APITOKEN_KEY_TYPE` | [`key_type`](Self::key_type) | `int` |
/// | `APITOKEN_EXPIRATION` | [`expiration`](Self::expiration) | `0` (never) |
/// | `APITOKEN_PREFIX` | [`prefix`](Self::prefix) | none |
/// | `APITOKEN_SCHEDULE_PRUNE` | [`schedule_prune`](Self::schedule_prune) | `false` |
/// | `APITOKEN_PRUNE_HOURS` | [`prune_hours`](Self::prune_hours) | `24` |
///
/// Change a setting in code from your application's `with_config`:
///
/// ```no_run
/// use crenspire_apitoken::ApiTokenConfig;
/// use laravel::Application;
///
/// Application::configure().with_config(|config, _env| {
///     config.section_mut::<ApiTokenConfig>().prefix = "acme_".to_owned();
/// });
/// ```
#[derive(Debug, Clone, Section)]
pub struct ApiTokenConfig {
    /// The column type of `tokenable_id`. Choose it before the migration runs: changing it later
    /// needs a migration of your own.
    #[env("APITOKEN_KEY_TYPE", default = KeyType::Int)]
    pub key_type: KeyType,

    /// How many minutes a token works after it was created, on top of any expiry the token itself
    /// carries. `0` means tokens don't expire unless created with an expiry.
    #[env("APITOKEN_EXPIRATION", default = 0)]
    pub expiration: u64,

    /// Starts every new token's secret, such as `acme_`, so secret scanners can recognise leaked
    /// tokens. ASCII letters, digits, `_` and `-`, at most 32 characters.
    #[env("APITOKEN_PREFIX")]
    pub prefix: String,

    /// Whether `apitoken:prune-expired` runs every day on the application's scheduler.
    #[env("APITOKEN_SCHEDULE_PRUNE", default = false)]
    pub schedule_prune: bool,

    /// How many hours an expired token is kept before `apitoken:prune-expired` deletes it, and the
    /// default of its `--hours` option.
    #[env("APITOKEN_PRUNE_HOURS", default = 24)]
    pub prune_hours: u64,
}

impl ApiTokenConfig {
    /// Returns how long a token works after it was created, or `None` when tokens don't expire by
    /// age.
    #[must_use]
    pub fn lifetime(&self) -> Option<SignedDuration> {
        let minutes = i64::try_from(self.expiration).ok().filter(|minutes| *minutes > 0)?;

        Some(SignedDuration::from_secs(minutes.saturating_mul(60)))
    }

    /// Returns a description of each setting that can't work, such as a prefix with a space.
    #[must_use]
    pub fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if let Some(bad) = self
            .prefix
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || *c == '_' || *c == '-'))
        {
            problems.push(format!(
                "the prefix `{}` has the character `{bad}`: use only ASCII letters, digits, underscores, and \
                 dashes in APITOKEN_PREFIX",
                self.prefix
            ));
        }
        if self.prefix.len() > 32 {
            problems.push(format!(
                "the prefix `{}` is longer than 32 characters: shorten APITOKEN_PREFIX",
                self.prefix
            ));
        }
        problems
    }
}

/// The column type of `tokenable_id`. Pick the one that matches the primary keys of the models
/// that hold tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum KeyType {
    /// A big integer column, for `i64`, `u64` and other integer keys. `APITOKEN_KEY_TYPE=int`.
    #[default]
    Int,
    /// A UUID column, for `Uuid` keys. `APITOKEN_KEY_TYPE=uuid`.
    Uuid,
    /// A string column, for ULIDs and other string keys. `APITOKEN_KEY_TYPE=string`.
    String,
}

impl KeyType {
    /// Returns the name the environment uses: `int`, `uuid`, or `string`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Int => "int",
            Self::Uuid => "uuid",
            Self::String => "string",
        }
    }
}

impl fmt::Display for KeyType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The error for an `APITOKEN_KEY_TYPE` that isn't `int`, `uuid`, or `string`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` isn't one of int, uuid, or string: set APITOKEN_KEY_TYPE to the type of your users' IDs")]
pub struct UnknownKeyType(pub String);

impl FromStr for KeyType {
    type Err = UnknownKeyType;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "int" => Ok(Self::Int),
            "uuid" => Ok(Self::Uuid),
            "string" => Ok(Self::String),
            _ => Err(UnknownKeyType(value.to_owned())),
        }
    }
}
