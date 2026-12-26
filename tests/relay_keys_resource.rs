//! `RelayKeyResource` lists, creates, edits and deletes relay keys, and keeps what a user sees of its
//! form and table in `tests/snapshots/relay-keys.user.json`.

use app::admin::resources::RelayKeyResource;
use app::models::{RelayKey, User};
use halogen::testing::{assert_resource_smoke, assert_schema_snapshot};
use laravel::testing::prelude::*;

#[laravel::test]
async fn relay_keys_pass_the_smoke_test(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    // The users whom the policy denies, such as `[&viewer]`, once it denies anyone.
    assert_resource_smoke::<RelayKeyResource>(&app, &user, [], async || RelayKey::factory().create().await).await
}

#[laravel::test]
async fn relay_keys_keep_their_schema(_app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    assert_schema_snapshot::<RelayKeyResource>(&user, "user").await
}
