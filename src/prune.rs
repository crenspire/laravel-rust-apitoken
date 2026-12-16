//! Deleting expired tokens.

use laravel::config::Section;
use laravel::console::{Console, command};
use laravel::db::{self, col};
use laravel::time::{SignedDuration, Timestamp};

use crate::config::ApiTokenConfig;
use crate::token::TABLE;

/// Deletes the tokens that expired more than `hours` hours ago, through their `expires_at` or
/// through `APITOKEN_EXPIRATION`, and returns how many it deleted.
///
/// # Errors
///
/// Fails when a query fails.
pub async fn prune_expired(hours: u64) -> laravel::Result<u64> {
    let hours = i64::try_from(hours).unwrap_or(i64::MAX / 3600);
    let cutoff = laravel::now()
        .timestamp()
        .checked_sub(SignedDuration::from_hours(hours))
        .unwrap_or(Timestamp::MIN);
    let mut deleted = db::table(TABLE).filter(col("expires_at").lt(cutoff)).delete().await?;

    if let Some(lifetime) = laravel::config().section::<ApiTokenConfig>().lifetime() {
        let created_before = cutoff.checked_sub(lifetime).unwrap_or(Timestamp::MIN);
        deleted += db::table(TABLE)
            .filter(col("created_at").lt(created_before))
            .delete()
            .await?;
    }

    Ok(deleted)
}

/// Delete API tokens that expired some hours ago.
#[command("apitoken:prune-expired")]
pub async fn prune_expired_command(
    /// Delete tokens that expired more than this many hours ago (APITOKEN_PRUNE_HOURS).
    #[arg(long, value_name = "HOURS")]
    hours: Option<u64>,
    config: Section<ApiTokenConfig>,
    console: &mut Console,
) -> laravel::Result<()> {
    let hours = hours.unwrap_or(config.prune_hours);
    let deleted = prune_expired(hours).await?;

    console.success(format!(
        "Deleted {deleted} tokens that expired more than {hours} hours ago."
    ));

    Ok(())
}
