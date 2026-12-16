//! The request guard that authenticates `Authorization: Bearer` tokens, and the current token.

use std::fmt;
use std::marker::PhantomData;
use std::ops::Deref;

use laravel::auth::{Authenticatable, RequestGuard};
use laravel::axum::extract::{FromRequestParts, OptionalFromRequestParts};
use laravel::axum::http::request::Parts;
use laravel::db;
use laravel::http::Request;
use laravel::model::Model;
use laravel::time::SignedDuration;
use serde::de::DeserializeOwned;

use crate::config::ApiTokenConfig;
use crate::token::PersonalAccessToken;
use crate::tokens;

/// `last_used_at` is written at most this often.
const LAST_USED_EVERY: SignedDuration = SignedDuration::from_secs(60);

/// The package's [`RequestGuard`] for users of type `U`, a model that derives `Authenticatable`.
///
/// Packages can't register guards, so register it in your application in one line, then protect
/// routes with `Authenticate::via`:
///
/// ```no_run
/// # use laravel::auth::{Authenticatable, RememberToken};
/// # use laravel::hash::PasswordHash;
/// # use laravel::model::model;
/// # #[model] #[derive(Authenticatable)] pub struct User { pub id: i64, pub email: String,
/// #     #[serde(skip)] pub password: PasswordHash, #[serde(skip)] pub remember_token: Option<RememberToken> }
/// use crenspire_apitoken::TokenGuard;
/// use laravel::auth::Authenticate;
///
/// laravel::Application::configure()
///     .with_services(|app| {
///         app.instance(TokenGuard::<User>::new());
///     })
///     .with_routing(|routing, _| {
///         routing.api(|route| {
///             route.middleware(Authenticate::via::<TokenGuard<User>>()).group(|route| {
///                 // ...
///             });
///         });
///     });
/// ```
///
/// The guard reads the bearer token, finds the stored token by its key and compares the secret's
/// hash in constant time, rejects expired tokens and tokens of other model types, loads the owner,
/// writes `last_used_at` at most once a minute, and adds the token to the request as a
/// [`CurrentToken`].
pub struct TokenGuard<U>(PhantomData<fn() -> U>);

impl<U> TokenGuard<U> {
    /// Returns the guard.
    #[must_use]
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<U> Default for TokenGuard<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U> fmt::Debug for TokenGuard<U> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "TokenGuard<{}>", std::any::type_name::<U>())
    }
}

impl<U: Model + Authenticatable> RequestGuard for TokenGuard<U> {
    type User = U;

    async fn user(&self, request: &Request) -> laravel::Result<Option<U>> {
        let Some(plain) = request.bearer_token().map(str::to_owned) else {
            return Ok(None);
        };
        let Some(mut token) = tokens::find_token(&plain).await? else {
            return Ok(None);
        };
        let lifetime = laravel::config().section::<ApiTokenConfig>().lifetime();
        let now = laravel::now().timestamp();
        if !token.belongs_to::<U>() || token.is_expired(now, lifetime) {
            return Ok(None);
        }
        let Some(user) = find_owner::<U>(&token.tokenable_id).await? else {
            return Ok(None);
        };

        let stale = token
            .last_used_at
            .is_none_or(|used| used.checked_add(LAST_USED_EVERY).is_ok_and(|next| now >= next));
        if stale {
            tokens::touch(token.id, now).await?;
            token.last_used_at = Some(now);
        }
        // The guard can't attach the token to the request in Laravel Rust 0.3 (it only reads it),
        // so `CurrentToken` looks the token up again from the same header.
        let _ = token;

        Ok(Some(user))
    }
}

/// Loads the model of type `U` whose key, as text, is `key`.
async fn find_owner<U: Model>(key: &str) -> laravel::Result<Option<U>> {
    let Some(key) = parse_key::<U::Key>(key) else {
        return Ok(None);
    };
    let mut query = db::table(U::META.table).filter(U::META.key.eq(key));
    if let Some(connection) = U::META.connection {
        query = query.connection(connection);
    }

    query.first::<U>().await
}

/// Parses a key stored as text into a model's key type, which deserializes from a JSON string
/// (UUIDs, ULIDs, strings) or a JSON number (integers).
fn parse_key<K: DeserializeOwned>(key: &str) -> Option<K> {
    if let Ok(parsed) = serde_json::from_value(serde_json::Value::String(key.to_owned())) {
        return Some(parsed);
    }
    if let Ok(number) = key.parse::<i64>() {
        return serde_json::from_value(serde_json::Value::from(number)).ok();
    }

    key.parse::<u64>()
        .ok()
        .and_then(|number| serde_json::from_value(serde_json::Value::from(number)).ok())
}

/// The token that authenticated the request, which [`TokenGuard`] adds. Take it as a handler
/// argument:
///
/// ```no_run
/// use crenspire_apitoken::CurrentToken;
///
/// pub async fn deploy(token: CurrentToken) -> laravel::Result<&'static str> {
///     laravel::abort_unless(token.can("servers:deploy"), 403)?;
///
///     Ok("Deploying")
/// }
/// ```
///
/// A request without a token, such as a guest's or one authenticated by the session, is rejected
/// with a `401`. Take `Option<CurrentToken>` to get `None` for it instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentToken(pub PersonalAccessToken);

impl CurrentToken {
    /// Deletes the token, such as for a "log out" endpoint of a mobile app, and returns whether it
    /// was stored.
    ///
    /// # Errors
    ///
    /// Fails when the query fails.
    pub async fn revoke(&self) -> laravel::Result<bool> {
        if self.0.is_transient() {
            return Ok(false);
        }

        tokens::delete(self.0.id).await
    }

    /// Returns the token.
    #[must_use]
    pub fn into_inner(self) -> PersonalAccessToken {
        self.0
    }
}

impl Deref for CurrentToken {
    type Target = PersonalAccessToken;

    fn deref(&self) -> &PersonalAccessToken {
        &self.0
    }
}

impl<S: Send + Sync> FromRequestParts<S> for CurrentToken {
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> laravel::Result<Self> {
        token_of(parts)
            .await?
            .ok_or_else(|| laravel::abort_with(401, "Unauthenticated."))
    }
}

impl<S: Send + Sync> OptionalFromRequestParts<S> for CurrentToken {
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> laravel::Result<Option<Self>> {
        token_of(parts).await
    }
}

/// The request's token: one a middleware or test attached, or else the unexpired stored token its
/// `Authorization: Bearer` header names.
async fn token_of(parts: &Parts) -> laravel::Result<Option<CurrentToken>> {
    if let Some(token) = parts.extensions.get::<CurrentToken>() {
        return Ok(Some(token.clone()));
    }
    let Some(plain) = parts
        .headers
        .get(laravel::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim().to_owned())
        .filter(|token| !token.is_empty())
    else {
        return Ok(None);
    };

    unexpired(&plain).await
}

/// The stored token that `plain` names, unless it has expired.
async fn unexpired(plain: &str) -> laravel::Result<Option<CurrentToken>> {
    let Some(token) = tokens::find_token(plain).await? else {
        return Ok(None);
    };
    let lifetime = laravel::config().section::<ApiTokenConfig>().lifetime();
    if token.is_expired(laravel::now().timestamp(), lifetime) {
        return Ok(None);
    }

    Ok(Some(CurrentToken(token)))
}

/// Returns the unexpired token that `request` carries in its `Authorization: Bearer` header (or
/// that a test attached), if any.
///
/// # Errors
///
/// Fails when the query fails.
pub async fn current(request: &Request) -> laravel::Result<Option<PersonalAccessToken>> {
    if let Some(token) = request.extension::<CurrentToken>() {
        return Ok(Some(token.0.clone()));
    }
    let Some(plain) = request.bearer_token() else {
        return Ok(None);
    };

    Ok(unexpired(plain).await?.map(CurrentToken::into_inner))
}

/// The owner of the request's token, for routes that guests may also reach. Take
/// `Option<TokenUser<User>>` to get `None` for a guest, or `TokenUser<User>` to reject one with a
/// `401`:
///
/// ```no_run
/// # use laravel::auth::{Authenticatable, RememberToken};
/// # use laravel::hash::PasswordHash;
/// # use laravel::model::model;
/// # #[model] #[derive(Authenticatable)] pub struct User { pub id: i64, pub name: String,
/// #     #[serde(skip)] pub password: PasswordHash, #[serde(skip)] pub remember_token: Option<RememberToken> }
/// use crenspire_apitoken::TokenUser;
///
/// async fn feed(user: Option<TokenUser<User>>) -> String {
///     match user {
///         Some(TokenUser(user)) => format!("feed for {}", user.name),
///         None => "public feed".to_owned(),
///     }
/// }
/// ```
#[derive(Debug, Clone)]
pub struct TokenUser<U>(pub U);

impl<U> Deref for TokenUser<U> {
    type Target = U;

    fn deref(&self) -> &U {
        &self.0
    }
}

impl<U: Model + Authenticatable, S: Send + Sync> FromRequestParts<S> for TokenUser<U> {
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> laravel::Result<Self> {
        <Self as OptionalFromRequestParts<S>>::from_request_parts(parts, state)
            .await?
            .ok_or_else(|| laravel::abort_with(401, "Unauthenticated."))
    }
}

impl<U: Model + Authenticatable, S: Send + Sync> OptionalFromRequestParts<S> for TokenUser<U> {
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> laravel::Result<Option<Self>> {
        let Some(token) = token_of(parts).await? else {
            return Ok(None);
        };
        if !token.belongs_to::<U>() {
            return Ok(None);
        }

        Ok(find_owner::<U>(&token.tokenable_id).await?.map(Self))
    }
}
