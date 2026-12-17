# API Tokens

<!-- crenspire:header -->
![Laravel Rust 0.4](https://img.shields.io/badge/Laravel%20Rust-0.4-ff2d20) ![Rust 1.99+](https://img.shields.io/badge/rust-1.99%2B-dea584) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Also available for Laravel Go: [crenspire/laravel-go-apitoken](https://github.com/crenspire/laravel-go-apitoken).

<!-- crenspire:docs -->
**Documentation:** [crenspire.github.io/laravel-rust-apitoken](https://crenspire.github.io/laravel-rust-apitoken/)

Personal access tokens for [Laravel Rust](https://github.com/laravel/rust-framework) APIs, in the spirit of Laravel Sanctum's API tokens.

> [!NOTE]
> Laravel Rust is in beta. This crate targets `laravel-rust` 0.4 and may need changes when the framework releases breaking changes.

The table (`personal_access_tokens`), its columns, the migration name and the environment variables match the Laravel Go package [`github.com/crenspire/laravel-go-apitoken`](https://github.com/crenspire/laravel-go-apitoken), so both stacks can share one database.

## Installation

```shell
cargo add crenspire-apitoken
```

Until the crate is published on crates.io, add it from GitHub instead:

```shell
cargo add crenspire-apitoken --git https://github.com/crenspire/laravel-rust-apitoken
```

Register the provider, and the guard for your user type. Packages can't register guards, so this is one line in `with_services`:

```rust
use crenspire_apitoken::{ApiTokenServiceProvider, TokenGuard};

Application::configure()
    .with_providers(|providers| {
        providers.add(ApiTokenServiceProvider);
    })
    .with_services(|app| {
        app.instance(TokenGuard::<User>::new());
    })
```

Then run `laravel migrate`.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `APITOKEN_KEY_TYPE` | `int` | Column type of `tokenable_id`: `int`, `uuid`, or `string`. Set it before the first `migrate`. |
| `APITOKEN_EXPIRATION` | `0` | Minutes a token works after it's created. `0` means never, unless the token has its own expiry. |
| `APITOKEN_PREFIX` | none | Starts every secret, like `acme_`, for secret scanners. Letters, digits, `_` and `-`. |
| `APITOKEN_SCHEDULE_PRUNE` | `false` | Run `apitoken:prune-expired` daily. |
| `APITOKEN_PRUNE_HOURS` | `24` | How long expired tokens are kept before pruning. |

Override in code with `config.section_mut::<ApiTokenConfig>()` in `with_config`.

## Issuing tokens

```rust
let token = crenspire_apitoken::create(&user, "deploy-bot")
    .abilities(["servers:read", "servers:deploy"])
    .expires_at(laravel::now().timestamp().checked_add(SignedDuration::from_hours(24))?)
    .await?;

Json(json!({ "token": token.plain_text }))
```

The plain text (`<id>|<prefix><48 random letters and digits>`) is shown only once; the database keeps its SHA-256 hash. Without `.abilities(..)`, a token gets `*`, which grants everything.

## Protecting routes

```rust
use crenspire_apitoken::{CheckAbilities, CheckForAnyAbility, CurrentToken, TokenGuard};
use laravel::auth::Authenticate;

route.middleware(Authenticate::via::<TokenGuard<User>>()).group(|route| {
    route.get("/me", users::me);
    route.get("/servers", servers::index).middleware(CheckAbilities::new(["servers:read"]));
    route.get("/reports", reports::index).middleware(CheckForAnyAbility::new(["reports:read", "admin"]));
});
```

The guard finds the token by its ID, compares the hash in constant time, rejects expired tokens and tokens of other model types, and updates `last_used_at` at most once a minute. For routes that guests may also reach, skip the middleware and take `Option<TokenUser<User>>` in the handler.

In handlers, take `CurrentToken` (or `Option<CurrentToken>`), or call `crenspire_apitoken::token_can(&request, "ability")`. Like Sanctum, a user authenticated without a token (session, `acting_as`) may use every ability; guests get a `401`, tokens without the ability a `403`.

## Listing and revoking

```rust
let tokens = crenspire_apitoken::tokens(&user).await?;   // newest first; hashes never serialize
crenspire_apitoken::revoke(&user, id).await?;              // only the user's own token
crenspire_apitoken::revoke_all(&user).await?;
token.revoke().await?;                                     // a CurrentToken, e.g. "log out"
```

## Pruning

```shell
laravel apitoken:prune-expired --hours=24
```

Or set `APITOKEN_SCHEDULE_PRUNE=true`. `crenspire_apitoken::prune_expired(hours)` does the same from code.

## Testing

```rust
use crenspire_apitoken::testing::{ActingAsToken, token_for};

let token = token_for(&user, ["servers:read"]).await?;
app.get("/api/servers").token(&token).await.assert_ok();

app.post("/api/deploy").acting_as_token(&user, ["servers:read"]).await?.await.assert_forbidden();
```

These store a real token, so the request goes through the guard. The crate's own tests use SQLite in memory: `cargo test`.

## Roadmap

- Transient (unstored) test tokens, once `TestRequest` can carry request extensions.
- Events for token creation and use.
- A `HasApiTokens` extension trait on models.

## More packages

This package is one of crenspire's community packages for Laravel Rust. See them all at [github.com/crenspire](https://github.com/crenspire).

## License

MIT. See [LICENSE](LICENSE).
