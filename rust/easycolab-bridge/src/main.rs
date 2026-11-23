mod auth;
mod colab;
mod commands;
mod drive;
mod jupyter;
mod proxy;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "easycolab-bridge",
    version,
    about = "Native Rust Colab headless bridge and local authenticated ComfyUI proxy for EasyColab"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Local loopback reverse proxy injecting EasyColab Basic Auth for ComfyUI
    #[command(name = "comfy_proxy")]
    ComfyProxy {
        #[arg(long)]
        target: String,
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Check Google OAuth login status, CU balance, burn rate, and active VMs
    #[command(name = "auth_status")]
    AuthStatus,
    /// Generate Google OAuth2 authorization URL with PKCE
    #[command(name = "auth_url")]
    AuthUrl,
    /// Clear saved Google credentials and local Colab session cache
    #[command(name = "auth_logout")]
    AuthLogout,
    /// Exchange Google authorization code for OAuth tokens
    #[command(name = "auth_code")]
    AuthCode { code: String },
    /// Provision or reuse Colab GPU VM and deploy app.py
    #[command(name = "wake")]
    Wake {
        #[arg(long, default_value = "G4")]
        gpu: String,
        #[arg(long = "app-py")]
        app_py: Option<String>,
    },
    /// Mount Google Drive on the active Colab VM
    #[command(name = "mount_drive")]
    MountDrive,
    /// Single-shot keepalive pulse for active Colab sessions
    #[command(name = "keepalive")]
    Keepalive,
    /// Persistent keepalive daemon streaming KEEPALIVE_JSON lines
    #[command(name = "keepalive_daemon")]
    KeepaliveDaemon,
    /// Terminate and unassign all active Colab VMs
    #[command(name = "stop_all")]
    StopAll,
}

fn ensure_loopback_no_proxy() {
    for key in ["NO_PROXY", "no_proxy"] {
        let current = std::env::var(key).unwrap_or_default();
        let mut items: Vec<String> = current
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        for host in ["127.0.0.1", "localhost"] {
            if !items.iter().any(|x| x == host) {
                items.push(host.to_string());
            }
        }
        std::env::set_var(key, items.join(","));
    }
}

fn main() -> std::process::ExitCode {
    let _ = rustls::crypto::ring::default_provider().install_default();
    ensure_loopback_no_proxy();

    let cli = Cli::parse();

    if let Cmd::ComfyProxy {
        target,
        port,
        password_stdin,
    } = cli.cmd
    {
        let code = proxy::run_proxy_cli(target, port, password_stdin);
        return std::process::ExitCode::from(code as u8);
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Failed to initialize tokio runtime: {err}");
            return std::process::ExitCode::from(1);
        }
    };

    rt.block_on(async move {
        match cli.cmd {
            Cmd::AuthStatus => commands::cmd_auth_status().await,
            Cmd::AuthUrl => commands::cmd_auth_url().await,
            Cmd::AuthLogout => commands::cmd_auth_logout().await,
            Cmd::AuthCode { code } => commands::cmd_auth_code(code).await,
            Cmd::Wake { gpu, app_py } => commands::cmd_wake(gpu, app_py).await,
            Cmd::MountDrive => commands::cmd_mount_drive().await,
            Cmd::Keepalive => commands::cmd_keepalive().await,
            Cmd::KeepaliveDaemon => commands::cmd_keepalive_daemon().await,
            Cmd::StopAll => commands::cmd_stop_all().await,
            Cmd::ComfyProxy { .. } => {}
        }
    });

    std::process::ExitCode::SUCCESS
}
