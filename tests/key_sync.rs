//! SQLite control plane stays in sync with the proxy's 0600 token file.

use std::os::unix::fs::PermissionsExt;

use app::models::RelayKey;
use app::proxy::auth::{KeyRecord, TokenFile};
use app::proxy::config::Config;
use app::proxy::db_sync;
use laravel::model::create;
use laravel::testing::prelude::*;

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fastvpnrelay-{}-{}-{}",
        name,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config_with_tokens(dir: &std::path::Path) -> Config {
    let cfg_path = dir.join("config.toml");
    let tokens_path = dir.join("tokens.json");
    let admin_path = dir.join("admin.token");
    std::fs::write(
        &cfg_path,
        format!(
            "tokens_file = {}\nadmin_token_file = {}\n",
            toml::Value::String(tokens_path.to_string_lossy().into_owned()),
            toml::Value::String(admin_path.to_string_lossy().into_owned())
        ),
    )
    .unwrap();
    Config::load(Some(&cfg_path)).unwrap()
}

#[laravel::test]
async fn sqlite_keys_are_mirrored_and_revoked_in_token_file(_app: Application) -> laravel::Result<()> {
    let dir = temp_dir("sync");
    let cfg = config_with_tokens(&dir);

    create!(RelayKey {
        name: "active-key",
        token_hash: "a".repeat(64),
        enabled: true,
        rpm: 90,
        max_concurrent: 12,
    })
    .await?;
    create!(RelayKey {
        name: "revoked-key",
        token_hash: "b".repeat(64),
        enabled: false,
        rpm: 60,
        max_concurrent: 8,
    })
    .await?;

    assert_eq!(db_sync::sync_db_to_file_with(&cfg).await?, 1);
    let file = TokenFile::load(&dir.join("tokens.json")).unwrap();
    assert_eq!(file.keys.len(), 1);
    assert_eq!(file.keys[0].name, "active-key");
    assert_eq!(file.keys[0].token_hash, "a".repeat(64));
    assert_eq!(file.keys[0].rpm, Some(90));
    assert_eq!(file.keys[0].max_concurrent, Some(12));
    let mode = std::fs::metadata(dir.join("tokens.json")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    RelayKey::query()
        .filter(RelayKey::name.eq("active-key"))
        .first()
        .await?
        .unwrap()
        .update()
        .enabled(false)
        .await?;
    assert_eq!(db_sync::sync_db_to_file_with(&cfg).await?, 0);
    assert!(TokenFile::load(&dir.join("tokens.json")).unwrap().keys.is_empty());

    std::fs::remove_dir_all(&dir).unwrap();
    Ok(())
}

#[laravel::test]
async fn legacy_tokens_are_imported_once(_app: Application) -> laravel::Result<()> {
    let dir = temp_dir("legacy");
    let cfg = config_with_tokens(&dir);

    TokenFile {
        keys: vec![KeyRecord {
            name: "legacy-key".into(),
            token_hash: "c".repeat(64),
            enabled: true,
            rpm: Some(30),
            max_concurrent: Some(4),
            created_at: 0,
        }],
    }
    .save(&cfg.tokens_file)
    .unwrap();

    assert_eq!(db_sync::import_legacy_tokens_with(&cfg).await?, 1);
    assert_eq!(db_sync::import_legacy_tokens_with(&cfg).await?, 0);
    let key = RelayKey::query()
        .filter(RelayKey::name.eq("legacy-key"))
        .first()
        .await?
        .expect("legacy key imported");
    assert_eq!(key.token_hash, "c".repeat(64));
    assert_eq!(key.rpm, 30);
    assert_eq!(key.max_concurrent, 4);

    std::fs::remove_dir_all(&dir).unwrap();
    Ok(())
}
