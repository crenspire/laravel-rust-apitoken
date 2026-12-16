mod common;

use common::User;
use crenspire_apitoken::{SECRET_LENGTH, create, find_token, hash, revoke, revoke_all, tokens};
use laravel::model::create as create_model;
use laravel::testing::prelude::*;

#[laravel::test(app = common::create)]
async fn create_returns_the_plain_text_once_and_stores_its_hash(app: Application) -> laravel::Result<()> {
    let user = create_model!(User { name: "Taylor" }).await?;

    let token = create(&user, "deploy-bot").abilities(["servers:read"]).await?;

    let (id, secret) = token.plain_text.split_once('|').expect("the plain text has an ID");
    assert_eq!(id, token.token.id.to_string());
    assert_eq!(secret.len(), SECRET_LENGTH);
    assert_eq!(token.token.hash, hash(secret));
    assert_eq!(token.token.tokenable_type, "user");
    assert_eq!(token.token.tokenable_id, user.id.to_string());
    assert!(token.token.can("servers:read"));
    assert!(token.token.cant("servers:deploy"));
    app.assert_database_has(
        "personal_access_tokens",
        json!({ "name": "deploy-bot", "token": hash(secret) }),
    )
    .await;
    app.assert_database_missing("personal_access_tokens", json!({ "token": secret }))
        .await;

    let found = find_token(&token.plain_text).await?.expect("the token is found");
    assert_eq!(found.id, token.token.id);
    assert!(find_token(secret).await?.is_some());
    assert!(find_token(&format!("{id}|wrong")).await?.is_none());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn tokens_without_abilities_grant_everything() -> laravel::Result<()> {
    let user = create_model!(User { name: "Taylor" }).await?;

    let everything = create(&user, "everything").await?;
    let nothing = create(&user, "nothing").abilities(Vec::<String>::new()).await?;

    assert!(everything.token.can_all(["a", "b"]));
    assert!(nothing.token.cant("a"));

    Ok(())
}

fn app_with_prefix() -> Application {
    common::configure().with_env("APITOKEN_PREFIX", "acme_").create()
}

#[laravel::test(app = app_with_prefix)]
async fn the_prefix_starts_the_secret(app: Application) -> laravel::Result<()> {
    let user = create_model!(User { name: "Taylor" }).await?;
    let token = create(&user, "scanner").await?;

    let (_, secret) = token.plain_text.split_once('|').expect("the plain text has an ID");
    assert!(secret.starts_with("acme_"));
    assert_eq!(secret.len(), "acme_".len() + SECRET_LENGTH);
    app.get("/api/me").token(&token.plain_text).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn listing_and_revoking_tokens() -> laravel::Result<()> {
    let taylor = create_model!(User { name: "Taylor" }).await?;
    let abigail = create_model!(User { name: "Abigail" }).await?;
    let first = create(&taylor, "first").await?;
    create(&taylor, "second").await?;
    let other = create(&abigail, "other").await?;

    let names: Vec<String> = tokens(&taylor).await?.into_iter().map(|token| token.name).collect();
    assert_eq!(names, ["second", "first"]);

    assert!(!revoke(&taylor, other.token.id).await?);
    assert!(revoke(&taylor, first.token.id).await?);
    assert_eq!(revoke_all(&taylor).await?, 1);
    assert_eq!(tokens(&abigail).await?.len(), 1);

    Ok(())
}

#[laravel::test]
async fn an_invalid_key_type_stops_the_application() {
    let error = common::configure()
        .with_env("APITOKEN_KEY_TYPE", "bigint")
        .try_create()
        .err()
        .expect("the application shouldn't start")
        .to_string();

    assert!(error.contains("APITOKEN_KEY_TYPE"), "{error}");
}

#[laravel::test]
async fn an_invalid_prefix_stops_the_application_at_boot() {
    let error = common::configure()
        .with_env("APITOKEN_PREFIX", "my app|")
        .create()
        .boot()
        .await
        .expect_err("booting should fail")
        .to_string();

    assert!(error.contains("APITOKEN_PREFIX"), "{error}");
}
