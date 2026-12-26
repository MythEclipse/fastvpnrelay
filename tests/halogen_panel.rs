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
async fn panel_assets_follow_the_https_scheme(app: Application) {
    // The TLS listener in src/proxy/serve.rs terminates HTTPS and passes
    // X-Forwarded-Proto: https to Laravel; generated asset URLs must be https.
    let response = app.get("/admin/login").header("x-forwarded-proto", "https").await;
    response.assert_ok();
    let html = response.text();
    assert!(
        html.contains("https://") && !html.contains("http://"),
        "panel HTML must only link https:// assets"
    );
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

#[laravel::test]
async fn usage_stats_api_returns_real_aggregated_data(app: Application) -> laravel::Result<()> {
    use app::models::RelayUsage;
    use laravel::model::create;

    let mut user = User::factory().create().await?;
    user.update().email_verified_at(laravel::now()).await?;

    let key = RelayKey::factory().create().await?;
    create!(RelayUsage {
        relay_key_id: Some(key.id),
        key_name: key.name.clone(),
        method: "CONNECT",
        host: "example.com",
        port: 443,
        allowed: true,
        bytes_in: 1200,
        bytes_out: 4800,
    })
    .await?;
    create!(RelayUsage {
        relay_key_id: None::<i64>,
        key_name: "public",
        method: "CONNECT",
        host: "blocked.local",
        port: 22,
        allowed: false,
        reason: Some("blocked_destination"),
        bytes_in: 0,
        bytes_out: 0,
    })
    .await?;

    let response = app.get("/admin/api/usage-stats?period=all").acting_as(&user).await;
    response.assert_ok();
    let json: serde_json::Value = serde_json::from_str(&response.text()).expect("valid JSON");
    assert_eq!(json["totals"]["totalRequests"], 2);
    assert_eq!(json["totals"]["allowedRequests"], 1);
    assert_eq!(json["totals"]["deniedRequests"], 1);
    assert_eq!(json["totals"]["bytesIn"], 1200);
    assert_eq!(json["totals"]["bytesOut"], 4800);
    assert_eq!(json["errorBreakdown"][0]["reason"], "blocked_destination");
    assert_eq!(json["recentRequests"].as_array().unwrap().len(), 2);
    Ok(())
}

#[laravel::test]
async fn unverified_user_cannot_read_usage_stats_api(app: Application) -> laravel::Result<()> {
    let user = User::factory().unverified().create().await?;
    let response = app.get("/admin/api/usage-stats?period=24h").acting_as(&user).await;
    assert!(
        !response.status().is_success(),
        "unverified user must not read usage stats API"
    );
    Ok(())
}
