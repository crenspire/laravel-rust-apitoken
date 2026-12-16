use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("name");
            table.string("password").nullable();
            table.remember_token();
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create("robots", |table| {
            table.id();
            table.string("name");
            table.string("password").nullable();
            table.remember_token();
            table.timestamps();
        })
        .await
}
