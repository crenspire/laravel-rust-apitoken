//! Helpers for testing applications that use the package.
//!
//! [`token_for`] stores a real token with the abilities you list and returns its plain text, so the
//! request runs through the guard as a client's would:
//!
//! ```no_run
//! # use laravel::model::model;
//! # #[model] pub struct User { pub id: i64 }
//! use crenspire_apitoken::testing::token_for;
//! use laravel::testing::prelude::*;
//!
//! # async fn test(app: Application, user: User) -> laravel::Result<()> {
//! let token = token_for(&user, ["servers:read"]).await?;
//!
//! app.post("/api/servers/1/deploy").token(&token).await.assert_forbidden();
//! # Ok(()) }
//! ```
//!
//! [`ActingAsToken::acting_as_token`] does the same on a request. A request sent with the
//! framework's `acting_as` has no token, so it may use every ability.

use std::future::Future;

use laravel::model::Model;
use laravel::testing::TestRequest;

use crate::tokens::create;

/// Stores a token named `testing` for `owner` that grants `abilities`, and returns its plain text.
/// Pass no abilities for a token that grants none, or `["*"]` for all of them.
///
/// # Errors
///
/// Fails when the token can't be stored.
pub async fn token_for<M: Model>(
    owner: &M,
    abilities: impl IntoIterator<Item = impl Into<String>>,
) -> laravel::Result<String> {
    let abilities: Vec<String> = abilities.into_iter().map(Into::into).collect();
    let token = create(owner, "testing").abilities(abilities).await?;

    Ok(token.plain_text)
}

/// Sends a test request with a stored token of a user, for
/// [`TestRequest`].
pub trait ActingAsToken: Sized {
    /// Stores a token for `owner` that grants `abilities`, as [`token_for`] does, and sends it as
    /// the request's bearer token:
    ///
    /// ```no_run
    /// # use laravel::model::model;
    /// # #[model] pub struct User { pub id: i64 }
    /// use crenspire_apitoken::testing::ActingAsToken;
    /// use laravel::testing::prelude::*;
    ///
    /// # async fn test(app: Application, user: User) -> laravel::Result<()> {
    /// app.get("/api/servers").acting_as_token(&user, ["servers:read"]).await?.await.assert_ok();
    /// # Ok(()) }
    /// ```
    fn acting_as_token<M: Model>(
        self,
        owner: &M,
        abilities: impl IntoIterator<Item = impl Into<String>>,
    ) -> impl Future<Output = laravel::Result<Self>>;
}

impl ActingAsToken for TestRequest {
    fn acting_as_token<M: Model>(
        self,
        owner: &M,
        abilities: impl IntoIterator<Item = impl Into<String>>,
    ) -> impl Future<Output = laravel::Result<Self>> {
        let pending = token_for(owner, abilities);
        async move { Ok(self.token(pending.await?)) }
    }
}
