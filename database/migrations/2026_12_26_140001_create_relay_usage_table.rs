use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("relay_usages", |table| {
            table.id();
            table.foreign_id("relay_key_id").nullable().references("relay_keys").null_on_delete();
            table.string("key_name");
            table.string("method").length(16);
            table.string("host");
            table.integer("port");
            table.boolean("allowed");
            table.string("reason").nullable();
            table.big_integer("bytes_in").default(0);
            table.big_integer("bytes_out").default(0);
            table.timestamps();
        })
        .await?;
    tx.schema()
        .alter("relay_usages", |table| {
            table.index(["created_at"]);
            table.index(["relay_key_id"]);
        })
        .await
}
