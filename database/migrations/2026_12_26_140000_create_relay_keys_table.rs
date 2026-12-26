use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("relay_keys", |table| {
            table.id();
            table.string("name").unique();
            // Hex-encoded SHA-256 of the raw client token; the raw token is never stored.
            table.string("token_hash").length(64).unique();
            table.boolean("enabled").default(true);
            table.integer("rpm").default(60);
            table.integer("max_concurrent").default(16);
            table.timestamps();
        })
        .await
}
