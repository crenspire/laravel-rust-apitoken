mod common;

use common::User;
use crenspire_apitoken::create;
use laravel::model::create as create_model;
use laravel::testing::prelude::*;
use laravel::time::{SignedDuration, ToSpan};

#[laravel::test(app = common::create)]
async fn prune_deletes_long_expired_tokens(app: Application) -> laravel::Result<()> {
    let user = create_model!(User { name: "Taylor" }).await?;
    let now = laravel::now().timestamp();
    create(&user, "long gone")
        .expires_at(now.checked_sub(SignedDuration::from_hours(48))?)
        .await?;
    create(&user, "just expired")
        .expires_at(now.checked_sub(SignedDuration::from_hours(1))?)
        .await?;
    create(&user, "forever").await?;

    app.command("apitoken:prune-expired").await.assert_successful();
    app.assert_database_count("personal_access_tokens", 2).await;
    app.assert_database_missing("personal_access_tokens", json!({ "name": "long gone" }))
        .await;

    app.command("apitoken:prune-expired --hours=0")
        .await
        .assert_successful();
    app.assert_database_count("personal_access_tokens", 1).await;

    Ok(())
}

fn app_with_expiration() -> Application {
    common::configure().with_env("APITOKEN_EXPIRATION", "60").create()
}

#[laravel::test(app = app_with_expiration)]
async fn prune_deletes_tokens_past_the_expiration(app: Application) -> laravel::Result<()> {
    let user = create_model!(User { name: "Taylor" }).await?;
    create(&user, "old").await?;
    app.travel(26.hours());
    create(&user, "new").await?;

    app.command("apitoken:prune-expired").await.assert_successful();
    app.assert_database_count("personal_access_tokens", 1).await;
    app.assert_database_has("personal_access_tokens", json!({ "name": "new" }))
        .await;

    Ok(())
}
