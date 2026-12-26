//! `RotateKey` runs on one relay key from its row in the table of `RelayKeyResource`.

use app::admin::actions::RotateKey;
use app::admin::resources::RelayKeyResource;
use app::models::{RelayKey, User};
use halogen::Status;
use halogen::testing::prelude::*;
use laravel::testing::prelude::*;

#[laravel::test]
async fn rotate_key_runs_on_a_record(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let relay_key = RelayKey::factory().create().await?;

    let title = format!("Token rotated for '{}'.", relay_key.name);
    app.halogen()
        .call_action::<RelayKeyResource, RotateKey>(relay_key.id, ())
        .acting_as(&user)
        .from(&app.halogen().index_url::<RelayKeyResource>())
        .follow_redirects()
        .await
        .assert_halogen()
        .assert_notified(Status::Success, &title);
    Ok(())
}
