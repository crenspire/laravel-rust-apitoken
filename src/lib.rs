//! Personal access tokens for [Laravel Rust](https://github.com/laravel/rust-framework) APIs, in the
//! spirit of Laravel Sanctum.
//!
//! Any model, usually your `User`, can hold tokens. Creating one returns its plain text once; the
//! database keeps only a SHA-256 hash of it:
//!
//! ```no_run
//! # use laravel::model::model;
//! # #[model] pub struct User { pub id: i64 }
//! # async fn example(user: User) -> laravel::Result<()> {
//! let token = crenspire_apitoken::create(&user, "deploy-bot").abilities(["servers:read"]).await?;
//! # Ok(()) }
//! ```
//!
//! Register [`ApiTokenServiceProvider`] in `with_providers`, and the guard for your user type in
//! `with_services` (packages can't register guards):
//!
//! ```no_run
//! # use laravel::auth::{Authenticatable, RememberToken};
//! # use laravel::hash::PasswordHash;
//! # use laravel::model::model;
//! # #[model] #[derive(Authenticatable)] pub struct User { pub id: i64, pub email: String,
//! #     #[serde(skip)] pub password: PasswordHash, #[serde(skip)] pub remember_token: Option<RememberToken> }
//! use crenspire_apitoken::{ApiTokenServiceProvider, TokenGuard};
//!
//! laravel::Application::configure()
//!     .with_providers(|providers| {
//!         providers.add(ApiTokenServiceProvider);
//!     })
//!     .with_services(|app| {
//!         app.instance(TokenGuard::<User>::new());
//!     });
//! ```
//!
//! Then protect routes with `Authenticate::via::<TokenGuard<User>>()`, and check abilities with
//! [`CheckAbilities`], [`CheckForAnyAbility`], [`CurrentToken`], or [`token_can`].
//!
//! The table, columns, migration name, and environment variables match the Laravel Go package
//! `github.com/crenspire/laravel-go-apitoken`, so both stacks can share one database.

#![deny(missing_docs)]

mod abilities;
mod config;
mod error;
mod guard;
mod prune;
pub mod testing;
mod token;
mod tokens;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

pub use crate::abilities::{CheckAbilities, CheckForAnyAbility, authorize_abilities, token_can};
pub use crate::config::{ApiTokenConfig, KeyType, UnknownKeyType};
pub use crate::error::ApiTokenError;
pub use crate::guard::{CurrentToken, TokenGuard, TokenUser, current};
pub use crate::prune::prune_expired;
pub use crate::token::{NewAccessToken, PersonalAccessToken, TABLE, WILDCARD};
pub use crate::tokens::{PendingToken, SECRET_LENGTH, create, find_token, hash, revoke, revoke_all, tokens};

laravel::db::migrations!(fn int_migrations = "database/migrations/int");
laravel::db::migrations!(fn uuid_migrations = "database/migrations/uuid");
laravel::db::migrations!(fn string_migrations = "database/migrations/string");

/// The package's service provider. Register it in `with_providers`.
///
/// It loads [`ApiTokenConfig`], adds the `personal_access_tokens` migration for the configured
/// [`KeyType`], registers `apitoken:prune-expired`, schedules it daily when
/// `APITOKEN_SCHEDULE_PRUNE` is on, and stops the application at boot when a setting can't work.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApiTokenServiceProvider;

impl ServiceProvider for ApiTokenServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config().section::<ApiTokenConfig>().clone();

        app.migrations().add(match config.key_type {
            KeyType::Int => int_migrations(),
            KeyType::Uuid => uuid_migrations(),
            KeyType::String => string_migrations(),
        });
        app.discover(env!("CARGO_CRATE_NAME"));
        if config.schedule_prune {
            app.schedule().command("apitoken:prune-expired").daily();
        }
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let problems = app.config().section::<ApiTokenConfig>().problems();
        if problems.is_empty() {
            return Ok(());
        }

        Err(laravel::abort_with(500, format!("apitoken: {}", problems.join("; "))))
    }
}
