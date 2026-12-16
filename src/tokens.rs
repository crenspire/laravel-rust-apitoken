//! Creating, finding, listing, and revoking tokens.

use std::future::{Future, IntoFuture};
use std::pin::Pin;

use laravel::db::{self, Json, Value, Values, col};
use laravel::model::Model;
use laravel::str::Uuid;
use laravel::time::Timestamp;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::{ApiTokenConfig, KeyType};
use crate::error::ApiTokenError;
use crate::token::{NewAccessToken, PersonalAccessToken, TABLE, WILDCARD};

/// The number of random letters and digits in a token's secret, after the prefix.
pub const SECRET_LENGTH: usize = 48;

/// Returns the hex SHA-256 hash of a token's secret, the part of its plain text after `|`, as the
/// `token` column stores it.
#[must_use]
pub fn hash(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

/// A reference to the model that owns tokens: its morph name and its key as text.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Owner {
    morph: &'static str,
    key: String,
}

impl Owner {
    fn of<M: Model>(model: &M) -> Self {
        Self {
            morph: M::META.morph,
            key: M::META.key.get(model).to_string(),
        }
    }

    /// The key as a value for a `tokenable_id` column of `key_type`.
    fn bind(&self, key_type: KeyType) -> Result<Value<'static>, ApiTokenError> {
        let invalid = || ApiTokenError::InvalidKey {
            morph: self.morph.to_owned(),
            key: self.key.clone(),
            key_type,
        };
        Ok(match key_type {
            KeyType::Int => Value::BigInteger(Some(self.key.parse::<i64>().map_err(|_| invalid())?)),
            KeyType::Uuid => Value::Uuid(Some(self.key.parse::<Uuid>().map_err(|_| invalid())?)),
            KeyType::String => Value::Text(Some(self.key.clone().into())),
        })
    }

    /// A query of the owner's tokens.
    fn tokens(&self) -> laravel::Result<db::Builder> {
        let key = self.bind(config().key_type)?;

        Ok(db::table(TABLE)
            .filter(col("tokenable_type").eq(self.morph))
            .filter(col("tokenable_id").eq(key)))
    }
}

fn config() -> ApiTokenConfig {
    laravel::config().section::<ApiTokenConfig>().clone()
}

/// Starts a token named `name` for `owner`, a model such as your `User`. Await it to store the
/// token and get its plain text:
///
/// ```no_run
/// # use laravel::model::model;
/// # #[model] pub struct User { pub id: i64 }
/// # async fn example(user: User) -> laravel::Result<()> {
/// let token = crenspire_apitoken::create(&user, "deploy-bot").abilities(["servers:read"]).await?;
///
/// println!("{}", token.plain_text);
/// # Ok(()) }
/// ```
///
/// A token created without calling `abilities` gets `*`, which grants every ability.
#[must_use = "a token is only created when you await it"]
pub fn create<M: Model>(owner: &M, name: impl Into<String>) -> PendingToken {
    PendingToken {
        owner: Owner::of(owner),
        name: name.into(),
        abilities: None,
        expires_at: None,
    }
}

/// A token being created, from [`create`]. Await it to store the token.
#[derive(Debug, Clone)]
#[must_use = "a token is only created when you await it"]
pub struct PendingToken {
    owner: Owner,
    name: String,
    abilities: Option<Vec<String>>,
    expires_at: Option<Timestamp>,
}

impl PendingToken {
    /// Sets what the token may do, such as `["servers:read", "servers:deploy"]`. An empty list
    /// makes a token that may do nothing; without this call the token gets `*`.
    pub fn abilities(mut self, abilities: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.abilities = Some(abilities.into_iter().map(Into::into).collect());
        self
    }

    /// Makes the token stop working at `expires_at`, such as `laravel::now().timestamp()` plus a
    /// day.
    pub fn expires_at(mut self, expires_at: impl Into<Timestamp>) -> Self {
        self.expires_at = Some(expires_at.into());
        self
    }

    async fn store(self) -> laravel::Result<NewAccessToken> {
        let config = config();
        let abilities = self.abilities.unwrap_or_else(|| vec![WILDCARD.to_owned()]);
        let secret = format!("{}{}", config.prefix, laravel::str::random(SECRET_LENGTH));
        let now = laravel::now().timestamp();

        let values = Values::new()
            .set("tokenable_type", self.owner.morph)
            .set("tokenable_id", self.owner.bind(config.key_type)?)
            .set("name", self.name)
            .set("token", hash(&secret))
            .set("abilities", Json(abilities))
            .set("expires_at", self.expires_at)
            .set("created_at", now)
            .set("updated_at", now);
        let id = db::table(TABLE).insert_get_id(values, "id").await?;

        let token = find_by_id(id).await?.ok_or_else(|| {
            laravel::Error::msg(format!("apitoken: the token {id} wasn't found after it was created"))
        })?;

        Ok(NewAccessToken {
            token,
            plain_text: format!("{id}|{secret}"),
        })
    }
}

impl IntoFuture for PendingToken {
    type Output = laravel::Result<NewAccessToken>;
    type IntoFuture = Pin<Box<dyn Future<Output = Self::Output> + Send>>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(self.store())
    }
}

async fn find_by_id(id: i64) -> laravel::Result<Option<PersonalAccessToken>> {
    db::table(TABLE)
        .filter(col("id").eq(id))
        .first::<PersonalAccessToken>()
        .await
}

/// Returns the stored token whose plain text is `plain`, or `None` when none matches.
///
/// It accepts `<id>|<secret>`, finding the token by its key and comparing the secret's hash in
/// constant time, and a bare secret, finding the token by its hash. It doesn't check expiry or
/// the owner's type: the [guard](crate::TokenGuard) does.
///
/// # Errors
///
/// Fails when the query fails.
pub async fn find_token(plain: &str) -> laravel::Result<Option<PersonalAccessToken>> {
    let Some((id, secret)) = plain.split_once('|') else {
        let hashed = hash(plain);
        let token = db::table(TABLE)
            .filter(col("token").eq(hashed.clone()))
            .first::<PersonalAccessToken>()
            .await?;

        return Ok(token.filter(|token| matches(&token.hash, &hashed)));
    };

    let Some(id) = id.parse::<i64>().ok().filter(|id| *id > 0) else {
        return Ok(None);
    };
    if secret.is_empty() {
        return Ok(None);
    }
    let hashed = hash(secret);

    Ok(find_by_id(id).await?.filter(|token| matches(&token.hash, &hashed)))
}

fn matches(stored: &str, hashed: &str) -> bool {
    stored.as_bytes().ct_eq(hashed.as_bytes()).into()
}

/// Returns the tokens of `owner`, newest first.
///
/// # Errors
///
/// Fails when the owner's key doesn't fit `APITOKEN_KEY_TYPE` or the query fails.
pub async fn tokens<M: Model>(owner: &M) -> laravel::Result<Vec<PersonalAccessToken>> {
    Owner::of(owner)
        .tokens()?
        .order_by(col("id").desc())
        .get::<PersonalAccessToken>()
        .await
}

/// Deletes the token of `owner` with the key `id`, and returns whether `owner` had one. Other
/// owners' tokens are left alone, so a handler may pass an ID from the request.
///
/// # Errors
///
/// Fails when the owner's key doesn't fit `APITOKEN_KEY_TYPE` or the query fails.
pub async fn revoke<M: Model>(owner: &M, id: i64) -> laravel::Result<bool> {
    let deleted = Owner::of(owner).tokens()?.filter(col("id").eq(id)).delete().await?;

    Ok(deleted > 0)
}

/// Deletes every token of `owner` and returns how many it deleted, such as when the user changes
/// their password.
///
/// # Errors
///
/// Fails when the owner's key doesn't fit `APITOKEN_KEY_TYPE` or the query fails.
pub async fn revoke_all<M: Model>(owner: &M) -> laravel::Result<u64> {
    Owner::of(owner).tokens()?.delete().await
}

/// Deletes the token with the key `id`, whoever owns it, and returns whether there was one.
pub(crate) async fn delete(id: i64) -> laravel::Result<bool> {
    let deleted = db::table(TABLE).filter(col("id").eq(id)).delete().await?;

    Ok(deleted > 0)
}

/// Records that the token with the key `id` was used at `now`.
pub(crate) async fn touch(id: i64, now: Timestamp) -> laravel::Result<()> {
    db::table(TABLE)
        .filter(col("id").eq(id))
        .update(Values::new().set("last_used_at", now).set("updated_at", now))
        .await?;

    Ok(())
}
