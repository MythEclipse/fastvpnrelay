//! Panel access control and one-time API key generation through Halogen.

use app::admin::actions::{GenerateKey, GenerateKeyInput};
use app::admin::resources::RelayKeyResource;
use app::models::{RelayKey, User};
use halogen::Status;
use halogen::testing::prelude::*;
use laravel::testing::prelude::*;

#[laravel::test]
async fn generate_key_action_creates_a_hashed_key(app: Application) -> laravel::Result<()> {
    let mut user = User::factory().create().await?;
    user.update().email_verified_at(laravel::now()).await?;

    app.halogen()
        .call_resource_action::<RelayKeyResource, GenerateKey>(GenerateKeyInput {
            name: "panel-key".into(),
            rpm: 42,
            max_concurrent: 7,
        })
        .acting_as(&user)
        .from(&app.halogen().index_url::<RelayKeyResource>())
        .follow_redirects()
        .await
        .assert_halogen()
        .assert_notified(Status::Success, "API key 'panel-key' created.");

    let key = RelayKey::query()
        .filter(RelayKey::name.eq("panel-key"))
        .first()
        .await?
        .expect("generated relay key was stored");
    assert_eq!(key.token_hash.len(), 64);
    assert!(key.enabled);
    assert_eq!(key.rpm, 42);
    assert_eq!(key.max_concurrent, 7);
    Ok(())
}

#[laravel::test]
async fn unverified_user_cannot_open_panel(app: Application) -> laravel::Result<()> {
    let user = User::factory().unverified().create().await?;
    let response = app.get("/admin").acting_as(&user).await;
    assert!(
        !response.status().is_success(),
        "unverified user must not access the relay panel"
    );
    Ok(())
}
