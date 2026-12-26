use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use fastvpnrelay::admin;
use fastvpnrelay::auth::{self, KeyStore, RateConfig, create_key, revoke_key};
use fastvpnrelay::config::Config;
use fastvpnrelay::relay::Relay;
use fastvpnrelay::rotation::Rotator;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Parser)]
#[command(
    name = "fastvpnrelay",
    about = "Authenticated public relay for FastVPN egress"
)]
struct Cli {
    /// Path to config.toml
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the relay (default)
    Serve,
    /// Manage public API keys
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },
    /// Show live relay status from the local admin endpoint
    Status,
    /// Ask the VPN watchdog to rotate the exit IP
    Rotate {
        #[arg(long, default_value = "admin_cli")]
        reason: String,
    },
}

#[derive(Subcommand)]
enum TokenAction {
    /// Generate a new key; the raw token is printed once
    Add {
        /// Human-readable label (letters, digits, '-' or '_')
        name: String,
        /// Requests per minute (default from config)
        #[arg(long)]
        rpm: Option<u32>,
        /// Concurrent tunnels (default from config)
        #[arg(long)]
        max_concurrent: Option<usize>,
    },
    /// List key names and limits (never prints secrets)
    List,
    /// Revoke a key by name
    Revoke { name: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "fastvpnrelay=info".into()),
        )
        .with_target(false)
        .init();

    let cfg = Config::load(cli.config.as_deref())?;
    match cli.command.unwrap_or(Commands::Serve) {
        Commands::Serve => {
            let keys = KeyStore::load(
                cfg.tokens_file.clone(),
                RateConfig {
                    rpm: cfg.default_rpm,
                    max_concurrent: cfg.default_max_concurrent,
                },
            )?;
            tracing::info!(
                upstream = %cfg.upstream,
                keys = keys.key_count().await,
                public_listen = %cfg.public_listen,
                local_listen = %cfg.local_listen,
                "starting fastvpnrelay"
            );
            let rotator = Arc::new(Rotator::new(
                cfg.rotate_url.clone(),
                cfg.status_url.clone(),
                cfg.auto_rotate,
                cfg.rotate_cooldown_secs,
            ));
            let relay = Relay::new(cfg, keys, rotator);
            relay.run().await
        }
        Commands::Token { action } => match action {
            TokenAction::Add {
                name,
                rpm,
                max_concurrent,
            } => {
                let token = create_key(&cfg.tokens_file, &name, rpm, max_concurrent)?;
                println!("{token}");
                tracing::info!(name = %name, "created API key");
                Ok(())
            }
            TokenAction::List => {
                let file = auth::TokenFile::load(&cfg.tokens_file)?;
                for k in file.keys {
                    println!(
                        "{}\tenabled={}\trpm={}\tmax_concurrent={}\tcreated_at={}",
                        k.name,
                        k.enabled,
                        k.rpm.unwrap_or(cfg.default_rpm),
                        k.max_concurrent.unwrap_or(cfg.default_max_concurrent),
                        k.created_at
                    );
                }
                Ok(())
            }
            TokenAction::Revoke { name } => {
                revoke_key(&cfg.tokens_file, &name)?;
                tracing::info!(name = %name, "revoked API key");
                Ok(())
            }
        },
        Commands::Status => {
            let body = admin_request(&cfg, "GET /status", None).await?;
            println!("{body}");
            Ok(())
        }
        Commands::Rotate { reason } => {
            let token = admin::load_admin_token(&Relay::new(
                cfg.clone(),
                KeyStore::load(
                    cfg.tokens_file.clone(),
                    RateConfig {
                        rpm: 1,
                        max_concurrent: 1,
                    },
                )?,
                Arc::new(Rotator::new(
                    cfg.rotate_url.clone(),
                    cfg.status_url.clone(),
                    false,
                    20,
                )),
            ));
            let body = admin_request(
                &cfg,
                "POST /rotate",
                Some((token, serde_json::json!({ "reason": reason }).to_string())),
            )
            .await?;
            println!("{body}");
            Ok(())
        }
    }
}

async fn admin_request(
    cfg: &Config,
    request_line: &str,
    auth: Option<(Option<String>, String)>,
) -> Result<String> {
    let mut stream = TcpStream::connect(cfg.admin_listen)
        .await
        .with_context(|| format!("connecting to admin {}", cfg.admin_listen))?;
    let mut req = format!("{request_line} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some((token, body)) = auth {
        if let Some(t) = token {
            req.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
        req.push_str("\r\n");
        req.push_str(&body);
    } else {
        req.push_str("\r\n");
    }
    stream.write_all(req.as_bytes()).await?;
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(15), stream.read_to_end(&mut raw))
        .await
        .context("admin request timed out")?;
    let text = String::from_utf8_lossy(&raw);
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or(&text);
    Ok(body.trim().to_string())
}
