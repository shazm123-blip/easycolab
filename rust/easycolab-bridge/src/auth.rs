use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rand::RngCore;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const COLAB_DOMAIN: &str = "https://colab.research.google.com";
pub const REMOTE_REDIRECT_URI: &str =
    "https://sdk.cloud.google.com/applicationdefaultauthcode.html";
pub const ADC_PUBLIC_CLIENT_PREFIX: &str = "764086051850-";
pub const PUBLIC_SCOPES: &[&str] = &[
    "openid",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/cloud-platform",
    "https://www.googleapis.com/auth/colaboratory",
    "https://www.googleapis.com/auth/drive.file",
];

// Runtime-decoded installed-app OAuth parameters (same as ios_app/Sources/ColabNativeBridge.swift).
const ENCODED_CLIENT_ID_BYTES: &[u8] = &[
    109, 108, 110, 106, 98, 108, 106, 111, 107, 98, 111, 106, 119, 108, 43, 40, 110, 42, 108, 61,
    42, 51, 108, 50, 52, 111, 106, 108, 42, 46, 98, 63, 48, 47, 43, 98, 105, 62, 51, 105, 110, 107,
    50, 47, 40, 116, 59, 42, 42, 41, 116, 61, 53, 53, 61, 54, 63, 47, 41, 63, 40, 57, 53, 52, 46,
    63, 52, 46, 116, 57, 53, 55,
];
const ENCODED_CLIENT_SECRET_BYTES: &[u8] = &[
    62, 119, 28, 22, 99, 111, 11, 107, 99, 43, 109, 23, 11, 55, 28, 42, 62, 109, 50, 18, 30, 106,
    14, 35,
];

fn decode_xor(bytes: &[u8]) -> String {
    let raw: Vec<u8> = bytes.iter().map(|b| b ^ 0x5A).collect();
    String::from_utf8(raw).unwrap_or_default()
}

#[derive(Debug, Clone)]
pub struct OAuthClientConfig {
    pub client_id: String,
    pub client_secret: String,
    pub token_uri: String,
    pub auth_uri: String,
}

#[derive(Debug, Clone)]
pub struct BridgePaths {
    pub token_config: PathBuf,
    pub pkce_verifier: PathBuf,
    pub account_profile_cache: PathBuf,
    pub rclone_drive_conf: PathBuf,
    pub sessions_json: PathBuf,
    pub custom_oauth_config: PathBuf,
}

impl BridgePaths {
    pub fn resolve() -> Self {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let colab_cli_dir = home.join(".config").join("colab-cli");
        Self {
            token_config: colab_cli_dir.join("token.json"),
            pkce_verifier: colab_cli_dir.join("pkce_verifier.txt"),
            account_profile_cache: colab_cli_dir.join("account_profile.json"),
            rclone_drive_conf: colab_cli_dir.join("rclone_drive.conf"),
            sessions_json: colab_cli_dir.join("sessions.json"),
            custom_oauth_config: home.join(".colab-cli-oauth-config.json"),
        }
    }
}

pub fn load_client_config(paths: &BridgePaths) -> OAuthClientConfig {
    if let Ok(raw) = fs::read_to_string(&paths.custom_oauth_config) {
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            let inner = val
                .get("installed")
                .or_else(|| val.get("web"))
                .unwrap_or(&val);
            if let (Some(cid), Some(sec)) = (
                inner.get("client_id").and_then(|v| v.as_str()),
                inner.get("client_secret").and_then(|v| v.as_str()),
            ) {
                if !cid.is_empty() && !sec.is_empty() {
                    let token_uri = inner
                        .get("token_uri")
                        .and_then(|v| v.as_str())
                        .unwrap_or("https://oauth2.googleapis.com/token")
                        .to_string();
                    let auth_uri = inner
                        .get("auth_uri")
                        .and_then(|v| v.as_str())
                        .unwrap_or("https://accounts.google.com/o/oauth2/v2/auth")
                        .to_string();
                    return OAuthClientConfig {
                        client_id: cid.to_string(),
                        client_secret: sec.to_string(),
                        token_uri,
                        auth_uri,
                    };
                }
            }
        }
    }

    OAuthClientConfig {
        client_id: decode_xor(ENCODED_CLIENT_ID_BYTES),
        client_secret: decode_xor(ENCODED_CLIENT_SECRET_BYTES),
        token_uri: "https://oauth2.googleapis.com/token".to_string(),
        auth_uri: "https://accounts.google.com/o/oauth2/v2/auth".to_string(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthTokenFile {
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub token_uri: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(default)]
    pub expiry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_project_id: Option<String>,
}

impl OAuthTokenFile {
    pub fn is_valid(&self) -> bool {
        let Some(tok) = self.token.as_deref() else {
            return false;
        };
        if tok.is_empty() {
            return false;
        }
        let Some(exp_str) = self.expiry.as_deref() else {
            return true;
        };
        let Ok(dt) = parse_iso_utc(exp_str) else {
            return false;
        };
        Utc::now() + ChronoDuration::seconds(60) < dt
    }

    pub fn fingerprint(&self) -> String {
        let src = self
            .refresh_token
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(self.token.as_deref())
            .unwrap_or("");
        let chars: Vec<char> = src.chars().collect();
        if chars.len() <= 20 {
            src.to_string()
        } else {
            chars[chars.len() - 20..].iter().collect()
        }
    }
}

fn parse_iso_utc(raw: &str) -> Result<DateTime<Utc>> {
    let trimmed = raw.trim();
    let normalized = trimmed.replace('Z', "+00:00");
    if let Ok(dt) = DateTime::parse_from_rfc3339(&normalized) {
        return Ok(dt.with_timezone(&Utc));
    }
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.f") {
        return Ok(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc));
    }
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S") {
        return Ok(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc));
    }
    Err(anyhow!("Invalid ISO timestamp: {raw}"))
}

pub fn ensure_private_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

pub fn write_private_file(path: &Path, content: &str) -> Result<()> {
    ensure_private_dir(path)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tmp");
    let tmp_name = format!(
        "{file_name}.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    );
    let tmp_path = path.with_file_name(tmp_name);
    let write_res: std::io::Result<()> = (|| {
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            fs::write(&tmp_path, content)?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res?;
    Ok(())
}

pub fn save_token_file(creds: &OAuthTokenFile, token_path: &Path) -> Result<()> {
    let serialized = serde_json::to_string(creds)?;
    write_private_file(token_path, &serialized)
}

pub fn delete_keyring_token() {
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("security")
            .args([
                "delete-generic-password",
                "-s",
                "google-colab-cli",
                "-a",
                "oauth_token",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

pub async fn load_saved_credentials(
    client: &Client,
    paths: &BridgePaths,
) -> Option<OAuthTokenFile> {
    let raw = fs::read_to_string(&paths.token_config).ok()?;
    let mut creds: OAuthTokenFile = serde_json::from_str(&raw).ok()?;
    if creds.is_valid() {
        return Some(creds);
    }

    let refresh_tok = creds.refresh_token.clone().filter(|s| !s.is_empty())?;
    let cfg = load_client_config(paths);
    let client_id = creds
        .client_id
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or(cfg.client_id);
    let client_secret = creds
        .client_secret
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or(cfg.client_secret);
    let token_uri = creds
        .token_uri
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or(cfg.token_uri);

    let resp = client
        .post(&token_uri)
        .form(&[
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
            ("refresh_token", refresh_tok.as_str()),
            ("grant_type", "refresh_token"),
        ])
        .timeout(std::time::Duration::from_secs(20))
        .send()
        .await
        .ok()?;

    if !resp.status().is_success() {
        return None;
    }
    let body: Value = resp.json().await.ok()?;
    let new_token = body.get("access_token").and_then(|v| v.as_str())?;
    let expires_in = body
        .get("expires_in")
        .and_then(|v| v.as_i64())
        .unwrap_or(3500);
    let expiry_dt = Utc::now() + ChronoDuration::seconds(expires_in);
    creds.token = Some(new_token.to_string());
    creds.expiry = Some(expiry_dt.format("%Y-%m-%dT%H:%M:%SZ").to_string());
    creds.client_id = Some(client_id);
    creds.client_secret = Some(client_secret);
    creds.token_uri = Some(token_uri);
    let _ = save_token_file(&creds, &paths.token_config);
    Some(creds)
}

pub fn generate_pkce_pair() -> (String, String) {
    let mut bytes = [0u8; 36];
    rand::rng().fill_bytes(&mut bytes);
    let verifier = URL_SAFE_NO_PAD.encode(bytes);
    let hash = Sha256::digest(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(hash);
    (verifier, challenge)
}

pub fn generate_state_token() -> String {
    let mut bytes = [0u8; 18];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn build_auth_url(cfg: &OAuthClientConfig, challenge: &str, state: &str) -> Result<String> {
    let mut url = url::Url::parse(&cfg.auth_uri)?;
    let scope_str = PUBLIC_SCOPES.join(" ");
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &cfg.client_id)
        .append_pair("redirect_uri", REMOTE_REDIRECT_URI)
        .append_pair("scope", &scope_str)
        .append_pair("state", state)
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("prompt", "select_account consent")
        .append_pair("access_type", "offline")
        .append_pair("token_usage", "remote");
    Ok(url.to_string())
}

pub fn extract_auth_code(raw_input: &str) -> Result<String> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Empty authorization code"));
    }
    if trimmed.contains(":/") || trimmed.contains("code=") || trimmed.contains("error=") {
        let parsed = url::Url::parse(trimmed).or_else(|_| {
            let query_part = trimmed.trim_start_matches('?');
            url::Url::parse(&format!("https://local.invalid/?{query_part}"))
        });
        if let Ok(parsed) = parsed {
            for (k, v) in parsed.query_pairs() {
                if k == "error" && !v.is_empty() {
                    return Err(anyhow!("{v}"));
                }
            }
            for (k, v) in parsed.query_pairs() {
                if k == "code" && !v.is_empty() {
                    return Ok(v.into_owned());
                }
            }
        }
    }
    Ok(trimmed.to_string())
}

pub async fn exchange_auth_code(
    client: &Client,
    cfg: &OAuthClientConfig,
    raw_code: &str,
    verifier: Option<&str>,
) -> Result<OAuthTokenFile> {
    let code = extract_auth_code(raw_code)?;
    let mut params = vec![
        ("code", code.as_str()),
        ("client_id", cfg.client_id.as_str()),
        ("client_secret", cfg.client_secret.as_str()),
        ("redirect_uri", REMOTE_REDIRECT_URI),
        ("grant_type", "authorization_code"),
    ];
    let verifier_clean = verifier.map(str::trim).filter(|s| !s.is_empty());
    if let Some(v) = verifier_clean {
        params.push(("code_verifier", v));
    }

    let resp = client
        .post(&cfg.token_uri)
        .form(&params)
        .timeout(std::time::Duration::from_secs(25))
        .send()
        .await
        .context("OAuth token request failed")?;
    let status = resp.status();
    let body: Value = resp.json().await.context("Invalid OAuth token JSON")?;
    if !status.is_success() || body.get("access_token").is_none() {
        let msg = body
            .get("error_description")
            .or_else(|| body.get("error"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("HTTP {status}"));
        return Err(anyhow!("{msg}"));
    }

    let access_token = body
        .get("access_token")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let refresh_token = body
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let expires_in = body
        .get("expires_in")
        .and_then(|v| v.as_i64())
        .unwrap_or(3500);
    let scopes = body
        .get("scope")
        .and_then(|v| v.as_str())
        .map(|s| s.split_whitespace().map(ToString::to_string).collect())
        .unwrap_or_else(|| PUBLIC_SCOPES.iter().map(|s| (*s).to_string()).collect());
    let expiry_dt = Utc::now() + ChronoDuration::seconds(expires_in);

    Ok(OAuthTokenFile {
        token: Some(access_token),
        refresh_token,
        token_uri: Some(cfg.token_uri.clone()),
        client_id: Some(cfg.client_id.clone()),
        client_secret: Some(cfg.client_secret.clone()),
        scopes: Some(scopes),
        expiry: Some(expiry_dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
        quota_project_id: None,
    })
}

pub async fn get_account_email(client: &Client, paths: &BridgePaths) -> String {
    let Some(creds) = load_saved_credentials(client, paths).await else {
        return String::new();
    };
    let tok_fp = creds.fingerprint();
    if !tok_fp.is_empty() && paths.account_profile_cache.exists() {
        if let Ok(raw) = fs::read_to_string(&paths.account_profile_cache) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                if val.get("fp").and_then(|v| v.as_str()) == Some(tok_fp.as_str()) {
                    if let Some(email) = val.get("email").and_then(|v| v.as_str()) {
                        if !email.is_empty() {
                            return email.to_string();
                        }
                    }
                }
            }
        }
    }

    if let Some(access_tok) = creds.token.as_deref().filter(|s| !s.is_empty()) {
        if let Ok(resp) = client
            .get("https://www.googleapis.com/oauth2/v2/userinfo")
            .bearer_auth(access_tok)
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<Value>().await {
                    let email = val
                        .get("email")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if !email.is_empty() && !tok_fp.is_empty() {
                        let cache = serde_json::json!({ "fp": tok_fp, "email": email });
                        let _ = write_private_file(
                            &paths.account_profile_cache,
                            &serde_json::to_string(&cache).unwrap_or_default(),
                        );
                    }
                    return email;
                }
            }
        }
    }
    String::new()
}

pub fn build_rclone_drive_conf_from_token_path(token_path: &Path) -> String {
    let Ok(raw_text) = fs::read_to_string(token_path) else {
        return String::new();
    };
    let Ok(creds) = serde_json::from_str::<OAuthTokenFile>(&raw_text) else {
        return String::new();
    };
    let client_id = creds.client_id.as_deref().unwrap_or("").trim();
    let quota_project = creds.quota_project_id.as_deref().unwrap_or("").trim();
    if client_id.starts_with(ADC_PUBLIC_CLIENT_PREFIX) && quota_project.is_empty() {
        return String::new();
    }
    let scopes = creds.scopes.as_deref().unwrap_or(&[]);
    let drive_scope = if scopes.iter().any(|s| s.ends_with("/drive")) {
        "drive"
    } else if scopes.iter().any(|s| s.contains("drive.file")) {
        "drive.file"
    } else {
        ""
    };
    let access_tok = creds.token.as_deref().unwrap_or("");
    let refresh_tok = creds.refresh_token.as_deref().unwrap_or("");
    if drive_scope.is_empty() || access_tok.is_empty() || refresh_tok.is_empty() {
        return String::new();
    }
    let mut tok_obj = serde_json::Map::new();
    tok_obj.insert("access_token".into(), Value::String(access_tok.to_string()));
    tok_obj.insert("token_type".into(), Value::String("Bearer".to_string()));
    tok_obj.insert(
        "refresh_token".into(),
        Value::String(refresh_tok.to_string()),
    );
    if let Some(exp) = creds.expiry.as_deref().filter(|s| !s.is_empty()) {
        tok_obj.insert("expiry".into(), Value::String(exp.to_string()));
    }
    let tok_json = serde_json::to_string(&Value::Object(tok_obj)).unwrap_or_default();
    format!(
        "[easycolab_gdrive]\ntype = drive\nclient_id = {client_id}\nclient_secret = {}\nscope = {drive_scope}\ntoken = {tok_json}\n",
        creds.client_secret.as_deref().unwrap_or("")
    )
}

pub fn load_or_build_rclone_drive_conf(paths: &BridgePaths) -> String {
    if let Ok(txt) = fs::read_to_string(&paths.rclone_drive_conf) {
        if txt.contains("[easycolab_gdrive]")
            && txt.contains("refresh_token")
            && !txt.contains(ADC_PUBLIC_CLIENT_PREFIX)
        {
            return txt;
        }
    }
    build_rclone_drive_conf_from_token_path(&paths.token_config)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionState {
    pub name: String,
    pub token: String,
    pub url: String,
    pub endpoint: String,
    #[serde(default)]
    pub token_expires_at: Option<Value>,
    #[serde(default)]
    pub kernel_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub variant: Option<String>,
    #[serde(default)]
    pub accelerator: Option<String>,
    #[serde(default)]
    pub machine_shape: Option<String>,
}

impl SessionState {
    pub fn token_ttl_seconds(&self) -> f64 {
        let Some(exp) = self.token_expires_at.as_ref() else {
            return 3600.0;
        };
        let now = Utc::now().timestamp() as f64;
        if let Some(num) = exp.as_f64() {
            return num - now;
        }
        if let Some(s) = exp.as_str() {
            if let Ok(dt) = parse_iso_utc(s) {
                return (dt.timestamp() as f64) - now;
            }
        }
        3600.0
    }
}

#[derive(Debug, Clone)]
pub struct SessionStore {
    path: PathBuf,
}

impl SessionStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn list(&self) -> BTreeMap<String, SessionState> {
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return BTreeMap::new();
        };
        if let Ok(map) = serde_json::from_str::<BTreeMap<String, SessionState>>(&raw) {
            return map;
        }
        if let Ok(arr) = serde_json::from_str::<Vec<SessionState>>(&raw) {
            let mut out = BTreeMap::new();
            for s in arr {
                out.insert(s.name.clone(), s);
            }
            return out;
        }
        BTreeMap::new()
    }

    fn write_map(&self, map: &BTreeMap<String, SessionState>) {
        if let Ok(json) = serde_json::to_string_pretty(map) {
            let _ = write_private_file(&self.path, &json);
        }
    }

    pub fn add(&self, s: SessionState) {
        let mut map = self.list();
        map.insert(s.name.clone(), s);
        self.write_map(&map);
    }

    pub fn remove(&self, name: &str) {
        let mut map = self.list();
        if map.remove(name).is_some() {
            self.write_map(&map);
        }
    }

    pub fn clear(&self) {
        self.write_map(&BTreeMap::new());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_xor_client_id() {
        let cfg = load_client_config(&BridgePaths {
            token_config: PathBuf::from("/nonexistent/token.json"),
            pkce_verifier: PathBuf::from("/nonexistent/pkce.txt"),
            account_profile_cache: PathBuf::from("/nonexistent/profile.json"),
            rclone_drive_conf: PathBuf::from("/nonexistent/rclone.conf"),
            sessions_json: PathBuf::from("/nonexistent/sessions.json"),
            custom_oauth_config: PathBuf::from("/nonexistent/custom.json"),
        });
        assert!(cfg.client_id.ends_with(".apps.googleusercontent.com"));
        assert!(!cfg.client_secret.is_empty());
    }

    #[test]
    fn test_build_rclone_conf_rejects_public_adc() {
        let dir = std::env::temp_dir().join(format!("ec_auth_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let tok_path = dir.join("token.json");

        let adc = serde_json::json!({
            "token": "ya29.test",
            "refresh_token": "1//refresh",
            "client_id": "764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com",
            "client_secret": "d-secret",
            "scopes": PUBLIC_SCOPES,
            "expiry": "2099-01-01T00:00:00Z"
        });
        fs::write(&tok_path, serde_json::to_string(&adc).unwrap()).unwrap();
        assert_eq!(build_rclone_drive_conf_from_token_path(&tok_path), "");

        let custom = serde_json::json!({
            "token": "ya29.test",
            "refresh_token": "1//refresh",
            "client_id": "1234567890-customapp.apps.googleusercontent.com",
            "client_secret": "c-secret",
            "scopes": PUBLIC_SCOPES,
            "expiry": "2099-01-01T00:00:00Z"
        });
        fs::write(&tok_path, serde_json::to_string(&custom).unwrap()).unwrap();
        let conf = build_rclone_drive_conf_from_token_path(&tok_path);
        assert!(conf.contains("[easycolab_gdrive]"));
        assert!(conf.contains("1234567890-customapp.apps.googleusercontent.com"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_extract_auth_code_bare_query_and_error() {
        assert_eq!(extract_auth_code("?code=4/0AbcXYZ&scope=email").unwrap(), "4/0AbcXYZ");
        assert_eq!(extract_auth_code("code=4/0BareCode&state=s1").unwrap(), "4/0BareCode");
        assert!(extract_auth_code("error=access_denied&state=s1").is_err());
        assert_eq!(
            extract_auth_code("https://sdk.cloud.google.com/applicationdefaultauthcode.html?code=4/0FullUrl").unwrap(),
            "4/0FullUrl"
        );
    }

    #[test]
    fn test_parse_iso_utc_fractional_naive() {
        let dt = parse_iso_utc("2026-11-29T12:34:56.123456").unwrap();
        assert_eq!(dt.format("%Y-%m-%dT%H:%M:%S").to_string(), "2026-11-29T12:34:56");
    }
}
