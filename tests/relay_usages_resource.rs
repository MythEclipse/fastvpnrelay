//! `RelayUsageResource` shows the proxy's request log as a read-only panel resource.

use app::admin::resources::RelayUsageResource;
use app::models::{RelayUsage, User};
use halogen::testing::assert_schema_snapshot;
use halogen::testing::prelude::*;
use laravel::testing::prelude::*;

#[laravel::test]
async fn relay_usages_are_read_only(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    RelayUsage::factory().create().await?;
    let url = app.halogen().index_url::<RelayUsageResource>();

    app.get(&url).acting_as(&user).await.assert_ok();
    app.get(format!("{url}/create"))
        .acting_as(&user)
        .await
        .assert_status(403);
    Ok(())
}

#[laravel::test]
async fn relay_usages_keep_their_schema(_app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    assert_schema_snapshot::<RelayUsageResource>(&user, "user").await
}
