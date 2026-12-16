//! The package's errors.

use laravel::errors::Status;

use crate::config::KeyType;

/// An error from creating, checking, or querying tokens. Each converts into `laravel::Error` with
/// `?`.
#[derive(Debug, thiserror::Error, Status)]
pub enum ApiTokenError {
    /// The request's token lacks an ability that the route or check needs. Answers with a `403`.
    #[error("This token doesn't have the ability: {0}.")]
    #[status(403)]
    MissingAbility(String),

    /// A model's key can't be stored in the `tokenable_id` column, such as a UUID key with
    /// `APITOKEN_KEY_TYPE=int`. A `500`.
    #[error(
        "apitoken: the key `{key}` of a `{morph}` isn't a valid {key_type} key: set APITOKEN_KEY_TYPE to the type \
         of your users' IDs"
    )]
    InvalidKey {
        /// The model's morph name.
        morph: String,
        /// The key, as text.
        key: String,
        /// The configured key type.
        key_type: KeyType,
    },
}
