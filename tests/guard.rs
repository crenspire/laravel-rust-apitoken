mod common;

use common::{Robot, User};
use crenspire_apitoken::testing::{ActingAsToken, token_for};
use crenspire_apitoken::{PersonalAccessToken, TABLE, create};
use laravel::db::{self, col};
use laravel::model::create as create_model;
use laravel::testing::prelude::*;
use laravel::time::{SignedDuration, Timestamp, ToSpan};

async fn stored(id: i64) -> laravel::Result<PersonalAccessToken> {
    Ok(db::table(TABLE)
        .filter(col("id").eq(id))
        .first::<PersonalAccessToken>()
        .await?
        .expect("the token is stored"))
}

#[laravel::test(app = common::create)]
async fn a_bearer_token_authenticates_its_owner(app: Application) -> laravel::Result<()> {
    let user = create_model!(User { name: "Taylor" }).await?;
    let token = create(&user, "cli").await?;

    app.get("/api/me")
        .token(&token.plain_text)
        .await
        .assert_ok()
        .assert_see("Taylor via cli");
    app.get("/api/me")
        .header("accept", "application/json")
        .await
        .assert_unauthorized();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn wrong_malformed_and_foreign_tokens_are_rejected(app: Application) -> laravel::Result<()> {
    let user = create_model!(User { name: "Taylor" }).await?;
    let token = create(&user, "cli").await?;
    let (id, secret) = token.plain_text.split_once('|').expect("the plain text has an ID");

    for plain in [
        format!("{id}|{}", "x".repeat(secret.len())),
        format!("999999|{secret}"),
        format!("abc|{secret}"),
        format!("{id}|"),
        "garbage".to_owned(),
    ] {
        app.get("/api/me").token(&plain).await.assert_unauthorized();
    }
    app.get("/api/me").token(secret).await.assert_ok();

    let _robot = create_model!(Robot { name: "R2" }).await?;
    app.get("/api/robot")
        .token(&token.plain_text)
        .await
        .assert_unauthorized();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn expired_tokens_are_rejected(app: Application) -> laravel::Result<()> {
    let user = create_model!(User { name: "Taylor" }).await?;
    let expires_at = laravel::now().timestamp().checked_add(SignedDuration::from_hours(1))?;
    let token = create(&user, "short").expires_at(expires_at).await?;

    app.get("/api/me").token(&token.plain_text).await.assert_ok();
    app.travel(61.minutes());
    app.get("/api/me").token(&token.plain_text).await.assert_unauthorized();

    Ok(())
}

fn app_with_expiration() -> Application {
    common::configure().with_env("APITOKEN_EXPIRATION", "30").create()
}

#[laravel::test(app = app_with_expiration)]
async fn the_expiration_setting_limits_every_token(app: Application) -> laravel::Result<()> {
    let user = create_model!(User { name: "Taylor" }).await?;
    let token = create(&user, "cli").await?;

    app.travel(29.minutes());
    app.get("/api/me").token(&token.plain_text).await.assert_ok();
    app.travel(2.minutes());
    app.get("/api/me").token(&token.plain_text).await.assert_unauthorized();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn last_used_at_is_written_at_most_once_a_minute(app: Application) -> laravel::Result<()> {
    let user = create_model!(User { name: "Taylor" }).await?;
    let token = create(&user, "cli").await?;
    app.freeze_second();

    app.get("/api/me").token(&token.plain_text).await.assert_ok();
    let first: Timestamp = stored(token.token.id).await?.last_used_at.expect("last_used_at is set");

    app.travel(30.seconds());
    app.get("/api/me").token(&token.plain_text).await.assert_ok();
    assert_eq!(stored(token.token.id).await?.last_used_at, Some(first));

    app.travel(31.seconds());
    app.get("/api/me").token(&token.plain_text).await.assert_ok();
    assert!(stored(token.token.id).await?.last_used_at > Some(first));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn ability_middleware(app: Application) -> laravel::Result<()> {
    let user = create_model!(User { name: "Taylor" }).await?;
    let reader = token_for(&user, ["servers:read", "reports:read"]).await?;
    let admin = token_for(&user, ["*"]).await?;

    app.get("/api/servers").token(&reader).await.assert_ok();
    app.get("/api/deploy").token(&reader).await.assert_forbidden();
    app.get("/api/reports").token(&reader).await.assert_ok();

    app.get("/api/deploy").token(&admin).await.assert_ok();

    // A user logged in without a token, as through the session, may use every ability.
    app.get("/api/deploy").acting_as(&user).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn acting_as_a_token_with_abilities(app: Application) -> laravel::Result<()> {
    let user = create_model!(User { name: "Taylor" }).await?;

    app.get("/api/servers")
        .acting_as_token(&user, ["servers:read"])
        .await?
        .await
        .assert_ok();
    app.get("/api/servers")
        .acting_as_token(&user, Vec::<String>::new())
        .await?
        .await
        .assert_forbidden();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn revoking_the_current_token(app: Application) -> laravel::Result<()> {
    let user = create_model!(User { name: "Taylor" }).await?;
    let token = create(&user, "phone").await?;

    app.delete("/api/token")
        .token(&token.plain_text)
        .await
        .assert_ok()
        .assert_see("true");
    app.get("/api/me").token(&token.plain_text).await.assert_unauthorized();
    app.assert_database_count("personal_access_tokens", 0).await;

    Ok(())
}

#[laravel::test(app = common::create)]
async fn optional_routes_allow_guests(app: Application) -> laravel::Result<()> {
    let user = create_model!(User { name: "Taylor" }).await?;
    let token = create(&user, "cli").await?;

    app.get("/api/feed").await.assert_ok().assert_see("public feed");
    app.get("/api/feed")
        .token(&token.plain_text)
        .await
        .assert_ok()
        .assert_see("feed for Taylor");

    Ok(())
}
