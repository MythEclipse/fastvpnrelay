use halogen::action::{Actions, DeleteAction, EditAction};
use halogen::form::{Form, Hidden, TextInput, ToggleButtons};
use halogen::table::{Table, TextColumn, ToggleColumn};

use crate::admin::actions::{GenerateKey, RotateKey};
use crate::models::{RelayKey, User};
use crate::policies::RelayKeyPolicy;
use crate::proxy::db_sync;

/// Public relay API keys. Only hashes are stored; use `Generate API key` or
/// `Rotate token` to obtain a raw token once.
#[halogen::resource(
    model = RelayKey,
    policy = RelayKeyPolicy,
    record_title_attribute = RelayKey::name,
    slug = "keys"
)]
impl halogen::ResourceHooks for RelayKeyResource {
    fn form(form: Form<RelayKey>) -> Form<RelayKey> {
        form.components((
            TextInput::new(RelayKey::name).required().max_length(64),
            TextInput::new(RelayKey::rpm).required().min_value(1),
            TextInput::new(RelayKey::max_concurrent).required().min_value(1),
            ToggleButtons::new(RelayKey::enabled)
                .options([(true, "Active"), (false, "Revoked")])
                .default(true),
            Hidden::fill_on_create(RelayKey::token_hash, |_user: &User| {
                crate::proxy::auth::hash_token(&crate::proxy::auth::generate_token())
            }),
        ))
    }

    fn table(table: Table<RelayKey>) -> Table<RelayKey> {
        table
            .filters((halogen::table::TernaryFilter::new(RelayKey::enabled),))
            .columns((
                TextColumn::new(RelayKey::name).sortable().searchable(),
                ToggleColumn::new(RelayKey::enabled).label("Status"),
                TextColumn::new(RelayKey::rpm).label("RPM").sortable(),
                TextColumn::new(RelayKey::max_concurrent)
                    .label("Max concurrent")
                    .sortable(),
                TextColumn::new(RelayKey::created_at).sortable(),
            ))
    }

    fn index_header_actions(actions: Actions<Self>, _: &()) -> Actions<Self> {
        actions.add_resource_action::<GenerateKey>()
    }

    fn record_actions(actions: Actions<Self>) -> Actions<Self> {
        actions.add::<RotateKey>().add::<EditAction>().add::<DeleteAction>()
    }

    async fn after_create(_key: &RelayKey, _input: &(), _user: &User) -> laravel::Result<()> {
        let _ = db_sync::sync_db_to_file().await;
        Ok(())
    }

    async fn after_save(_key: &RelayKey, _input: &(), _user: &User) -> laravel::Result<()> {
        let _ = db_sync::sync_db_to_file().await;
        Ok(())
    }

    async fn after_delete(key: &RelayKey, _user: &User) -> laravel::Result<()> {
        tracing::info!(name = %key.name, "relay key deleted");
        let _ = db_sync::sync_db_to_file().await;
        Ok(())
    }
}
