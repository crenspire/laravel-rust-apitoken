//! Checking the abilities of the request's token.

use laravel::http::{Middleware, Next, Request, Response};

use crate::error::ApiTokenError;
use crate::guard::current;

/// Returns whether `request` may use `ability`.
///
/// A request that a token authenticated may use the abilities the token grants. A user who logged
/// in another way, such as through the session on a route that chains `or_session`, or with
/// `acting_as` in a test, may use every ability, as Sanctum's first-party requests do. A guest may
/// use none.
///
/// # Errors
///
/// Fails when the session guard can't load the user.
pub async fn token_can(request: &Request, ability: &str) -> laravel::Result<bool> {
    if let Some(token) = current(request).await? {
        return Ok(token.can(ability));
    }

    request.authenticated().await
}

/// Returns `Ok` when `request` may use every one of `abilities`, as [`token_can`] decides, and
/// otherwise a `403` [`ApiTokenError::MissingAbility`] (or a `401` for a guest).
///
/// # Errors
///
/// Fails as described, or when the session guard can't load the user.
pub async fn authorize_abilities<'a>(
    request: &Request,
    abilities: impl IntoIterator<Item = &'a str>,
) -> laravel::Result<()> {
    if current(request).await?.is_none() && !request.authenticated().await? {
        return Err(laravel::abort_with(401, "Unauthenticated."));
    }
    for ability in abilities {
        if !token_can(request, ability).await? {
            return Err(ApiTokenError::MissingAbility(ability.to_owned()).into());
        }
    }

    Ok(())
}

/// Middleware that lets a request through only when its token grants every one of the abilities.
/// Guests get a `401` and tokens that lack an ability a `403`:
///
/// ```no_run
/// # use laravel::routing::Router;
/// # async fn deploy() {}
/// use crenspire_apitoken::CheckAbilities;
///
/// # fn routes(route: &mut Router) {
/// route.post("/servers/{server}/deploy", deploy).middleware(CheckAbilities::new(["servers:read", "servers:deploy"]));
/// # }
/// ```
///
/// Add it after the route's authentication, such as `Authenticate::via::<TokenGuard<User>>()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckAbilities {
    abilities: Vec<String>,
}

impl CheckAbilities {
    /// Returns the middleware for `abilities`.
    #[must_use]
    pub fn new(abilities: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            abilities: abilities.into_iter().map(Into::into).collect(),
        }
    }
}

impl Middleware for CheckAbilities {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        authorize_abilities(&request, self.abilities.iter().map(String::as_str)).await?;

        Ok(next.run(request).await)
    }
}

/// Middleware that lets a request through when its token grants at least one of the abilities.
/// Guests get a `401` and tokens that grant none of them a `403`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckForAnyAbility {
    abilities: Vec<String>,
}

impl CheckForAnyAbility {
    /// Returns the middleware for `abilities`.
    #[must_use]
    pub fn new(abilities: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            abilities: abilities.into_iter().map(Into::into).collect(),
        }
    }
}

impl Middleware for CheckForAnyAbility {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        if current(&request).await?.is_none() && !request.authenticated().await? {
            return Err(laravel::abort_with(401, "Unauthenticated."));
        }
        for ability in &self.abilities {
            if token_can(&request, ability).await? {
                return Ok(next.run(request).await);
            }
        }

        Err(ApiTokenError::MissingAbility(self.abilities.join(", ")).into())
    }
}
