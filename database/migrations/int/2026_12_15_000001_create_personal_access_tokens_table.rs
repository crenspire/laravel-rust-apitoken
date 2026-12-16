use laravel::db::Transaction;

/// Creates `personal_access_tokens` with a `tokenable_id` column for `APITOKEN_KEY_TYPE=int`,
/// like the Laravel Go package's migration of the same name.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("personal_access_tokens", |table| {
            table.id();
            table.string("tokenable_type");
            table.big_integer("tokenable_id");
            table.text("name");
            table.string("token").length(64).unique();
            table.json("abilities");
            table.timestamp("last_used_at").nullable();
            table.timestamp("expires_at").nullable().index();
            table.timestamps();

            table.index(["tokenable_type", "tokenable_id"]);
        })
        .await
}
