#![allow(dead_code)]

use crenspire_apitoken::{
    ApiTokenServiceProvider, CheckAbilities, CheckForAnyAbility, CurrentToken, TokenGuard, TokenUser,
};
use laravel::Application;
use laravel::auth::{Authenticatable, Authenticate, Authenticated, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::model::model;
use laravel::routing::Router;
use laravel::time::Timestamp;

laravel::db::migrations!(fn test_migrations = "tests/migrations");

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    #[serde(skip)]
    pub password: Option<PasswordHash>,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[model]
#[derive(Authenticatable)]
pub struct Robot {
    pub id: i64,
    pub name: String,
    #[serde(skip)]
    pub password: Option<PasswordHash>,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", "sqlite::memory:")
        .with_providers(|providers| {
            providers.add(ApiTokenServiceProvider);
        })
        .with_migrations(test_migrations())
        .with_services(|app| {
            app.instance(TokenGuard::<User>::new());
            app.instance(TokenGuard::<Robot>::new());
        })
        .with_routing(|routing, _| {
            routing.api(routes);
        })
        .refresh_database()
}

pub fn create() -> Application {
    configure().create()
}

fn routes(route: &mut Router) {
    route
        .middleware(Authenticate::via::<TokenGuard<User>>())
        .group(|route| {
            route.get("/me", me);
            route
                .get("/servers", servers)
                .middleware(CheckAbilities::new(["servers:read"]));
            route
                .get("/deploy", deploy)
                .middleware(CheckAbilities::new(["servers:read", "servers:deploy"]));
            route
                .get("/reports", reports)
                .middleware(CheckForAnyAbility::new(["reports:read", "admin"]));
            route.delete("/token", revoke_current);
        });
    route.get("/feed", feed);
    route
        .get("/robot", robot)
        .middleware(Authenticate::via::<TokenGuard<Robot>>());
}

async fn me(Authenticated(user): Authenticated<User>, token: Option<CurrentToken>) -> String {
    let name = token.map_or_else(|| "none".to_owned(), |token| token.name.clone());

    format!("{} via {name}", user.name)
}

async fn servers() -> &'static str {
    "servers"
}

async fn deploy() -> &'static str {
    "deploy"
}

async fn reports() -> &'static str {
    "reports"
}

async fn revoke_current(token: CurrentToken) -> laravel::Result<String> {
    Ok(token.revoke().await?.to_string())
}

async fn feed(user: Option<TokenUser<User>>) -> String {
    match user {
        Some(TokenUser(user)) => format!("feed for {}", user.name),
        None => "public feed".to_owned(),
    }
}

async fn robot(Authenticated(robot): Authenticated<Robot>) -> String {
    format!("robot {}", robot.name)
}
