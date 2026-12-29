use app::models::RelayKey;
use app::proxy::auth::{generate_token, hash_token};
use laravel::model::create;
use laravel::testing::prelude::*;

#[laravel::test]
async fn the_api_reports_laravels_version(app: Application) {
    app.get("/api/version")
        .await
        .assert_ok()
        .assert_json(json!({ "laravel": laravel::VERSION }));
}

#[laravel::test]
async fn api_rotate_allows_public_and_rejects_bad_keys(app: Application) -> laravel::Result<()> {
    let revoked_token = generate_token();
    create!(RelayKey {
        name: "revoked-api",
        token_hash: hash_token(&revoked_token),
        enabled: false,
        rpm: 60,
        max_concurrent: 8,
    })
    .await?;

    // Missing token is allowed in public mode (reaches rotator, 503 in tests without watchdog).
    let no_auth = app.post("/api/rotate").await;
    assert_eq!(no_auth.status(), 503);

    // Immediate second public rotate is rate-limited to prevent spam/DDoS.
    let limited = app.post("/api/rotate").await;
    assert_eq!(limited.status(), 429);
    assert!(limited.header("retry-after").is_some());

    // Invalid or revoked tokens are still rejected with 401.
    let bad_auth = app
        .post("/api/rotate")
        .header("authorization", "Bearer fvr_invalid")
        .await;
    assert_eq!(bad_auth.status(), 401);

    let revoked = app
        .post("/api/rotate")
        .header("authorization", format!("Bearer {revoked_token}"))
        .await;
    assert_eq!(revoked.status(), 401);

    Ok(())
}

#[laravel::test]
async fn api_vpn_status_allows_public_and_valid_keys(app: Application) -> laravel::Result<()> {
    // Missing token is allowed in public mode (reaches rotator, 503 in tests without watchdog).
    let no_auth = app.get("/api/vpn").await;
    assert_eq!(no_auth.status(), 503);

    let token = generate_token();
    create!(RelayKey {
        name: "active-api",
        token_hash: hash_token(&token),
        enabled: true,
        rpm: 60,
        max_concurrent: 8,
    })
    .await?;

    let res = app
        .get("/api/vpn")
        .header("authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(res.status(), 503);

    Ok(())
}

#[laravel::test]
async fn api_vpn_optimize_allows_valid_keys_and_rejects_bad_keys(app: Application) -> laravel::Result<()> {
    let token = generate_token();
    create!(RelayKey {
        name: "active-optimize",
        token_hash: hash_token(&token),
        enabled: true,
        rpm: 60,
        max_concurrent: 8,
    })
    .await?;

    let revoked_token = generate_token();
    create!(RelayKey {
        name: "revoked-optimize",
        token_hash: hash_token(&revoked_token),
        enabled: false,
        rpm: 60,
        max_concurrent: 8,
    })
    .await?;

    let valid = app
        .post("/api/vpn/optimize")
        .header("authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(valid.status(), 503);

    let bad_auth = app
        .post("/api/vpn/optimize")
        .header("authorization", "Bearer fvr_invalid")
        .await;
    assert_eq!(bad_auth.status(), 401);

    let revoked = app
        .post("/api/vpn/optimize")
        .header("authorization", format!("Bearer {revoked_token}"))
        .await;
    assert_eq!(revoked.status(), 401);

    Ok(())
}
