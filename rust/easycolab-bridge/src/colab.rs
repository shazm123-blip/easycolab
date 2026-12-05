use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use reqwest::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE,
};
use reqwest::{multipart, Client, Method, StatusCode};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::{load_saved_credentials, BridgePaths, SessionState, SessionStore, COLAB_DOMAIN};

#[derive(Debug)]
pub enum ColabApiError {
    NotLoggedIn,
    TooManyAssignments(String),
    HttpStatus { status: u16, body: String },
    RequestFailed(String),
    ProxyAuthExpired(u16),
    Other(String),
}

impl std::fmt::Display for ColabApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotLoggedIn => write!(f, "尚未绑定或 Google 授权已过期，请重新点击绑定登录"),
            Self::TooManyAssignments(msg) => write!(f, "{msg}"),
            Self::HttpStatus { status, body } => write!(f, "HTTP {status}: {body}"),
            Self::RequestFailed(msg) => write!(f, "{msg}"),
            Self::ProxyAuthExpired(code) => write!(f, "Runtime proxy HTTP {code}"),
            Self::Other(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for ColabApiError {}

impl ColabApiError {
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::RequestFailed(_) => true,
            Self::HttpStatus { status, .. } => matches!(status, 429 | 500 | 502 | 503 | 504),
            _ => false,
        }
    }

    pub fn tag(&self) -> String {
        match self {
            Self::HttpStatus { status, .. } => format!("HTTP {status}"),
            Self::RequestFailed(_) => "RequestException".to_string(),
            Self::TooManyAssignments(_) => "HTTP 412".to_string(),
            Self::ProxyAuthExpired(c) => format!("HTTP {c}"),
            Self::NotLoggedIn => "NotLoggedIn".to_string(),
            Self::Other(m) => m.clone(),
        }
    }
}

pub fn parse_colab_xssi_json(raw_text: &str) -> Value {
    let mut txt = raw_text.trim_start();
    if txt.starts_with(")]}'") {
        if let Some((_, rest)) = txt.split_once('\n') {
            txt = rest;
        } else {
            txt = txt.trim_start_matches(")]}'");
        }
    }
    let trimmed = txt.trim();
    if trimmed.is_empty() {
        return Value::Object(serde_json::Map::new());
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(Value::Object(map)) => Value::Object(map),
        _ => Value::Object(serde_json::Map::new()),
    }
}

pub fn web_safe_notebook_hash(id: Uuid) -> String {
    let mut s = id.simple().to_string();
    // Format as dashed UUID with '-' replaced by '_' and padded to 44 chars with '.'
    let hyphenated = id.hyphenated().to_string().replace('-', "_");
    s.clear();
    s.push_str(&hyphenated);
    while s.len() < 44 {
        s.push('.');
    }
    s
}

pub fn resolve_gpu_accel(gpu_type: &str) -> &'static str {
    match gpu_type.trim().to_ascii_lowercase().as_str() {
        "h100" => "H100",
        "g4" => "G4",
        "a100" => "A100",
        "l4" => "L4",
        "t4" => "T4",
        _ => "G4",
    }
}

pub fn gpu_display_label(accel: &str) -> &'static str {
    match accel {
        "G4" => "G4 (RTX PRO 6000 · 96GB)",
        "H100" => "H100",
        "A100" => "A100",
        "L4" => "L4",
        "T4" => "T4",
        _ => "G4 (RTX PRO 6000 · 96GB)",
    }
}

pub fn candidate_shapes_for_accel(accel: &str) -> Vec<Option<&'static str>> {
    match accel {
        "L4" => vec![None],
        "G4" | "H100" => vec![None, Some("hm")],
        _ => vec![Some("hm"), None],
    }
}

#[derive(Debug, Clone)]
pub struct ConsumptionUserInfo {
    pub paid_compute_units_balance: f64,
    pub consumption_rate_hourly: f64,
    pub assignments_count: i64,
}

#[derive(Debug, Clone)]
pub struct RuntimeProxyInfo {
    pub token: String,
    pub url: String,
    pub token_expires_at: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct Assignment {
    pub endpoint: String,
    pub accelerator: String,
    pub variant: String,
    pub machine_shape: String,
    pub runtime_proxy_info: RuntimeProxyInfo,
}

#[derive(Debug, Clone)]
pub struct AssignResult {
    pub endpoint: String,
    pub runtime_proxy_info: RuntimeProxyInfo,
}

fn normalize_shape_name(raw: Option<&str>) -> String {
    match raw.unwrap_or("").trim().to_ascii_uppercase().as_str() {
        "HIGH_RAM" | "HM" | "SHAPE_HIGH_RAM" | "1" => "HIGH_RAM".to_string(),
        _ => "STANDARD".to_string(),
    }
}

fn parse_proxy_info(v: &Value) -> RuntimeProxyInfo {
    let token = v
        .get("token")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let url = v
        .get("url")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let ttl_secs = v.get("tokenTtl").and_then(|x| {
        x.as_str()
            .and_then(|s| s.trim_end_matches('s').parse::<f64>().ok())
            .or_else(|| x.as_f64())
    });
    let exp_val = if let Some(exp_str) = v.get("tokenExpiresAt").and_then(|x| x.as_str()) {
        Some(Value::String(exp_str.to_string()))
    } else if let Some(ttl) = ttl_secs {
        let dt: DateTime<Utc> = Utc::now() + ChronoDuration::seconds(ttl.round() as i64);
        Some(Value::String(dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()))
    } else {
        None
    };
    RuntimeProxyInfo {
        token,
        url,
        token_expires_at: exp_val,
    }
}

pub struct ColabClient {
    pub http: Client,
    pub paths: BridgePaths,
}

impl ColabClient {
    pub fn new(http: Client, paths: BridgePaths) -> Self {
        Self { http, paths }
    }

    async fn bearer_token(&self) -> Result<String, ColabApiError> {
        let creds = load_saved_credentials(&self.http, &self.paths)
            .await
            .ok_or(ColabApiError::NotLoggedIn)?;
        creds
            .token
            .filter(|t| !t.is_empty())
            .ok_or(ColabApiError::NotLoggedIn)
    }

    pub async fn colab_tunnel_request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        multipart_file_id: Option<&str>,
        timeout: Duration,
    ) -> Result<(StatusCode, Value, String), ColabApiError> {
        let token = self.bearer_token().await?;
        self.colab_tunnel_request_to_base(
            COLAB_DOMAIN,
            &token,
            method,
            path,
            query,
            extra_headers,
            multipart_file_id,
            timeout,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn colab_tunnel_request_to_base(
        &self,
        base_url: &str,
        token: &str,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        multipart_file_id: Option<&str>,
        timeout: Duration,
    ) -> Result<(StatusCode, Value, String), ColabApiError> {
        let base = base_url.trim_end_matches('/');
        let mut url = url::Url::parse(&format!("{base}{path}"))
            .map_err(|e| ColabApiError::Other(e.to_string()))?;
        {
            let mut qp = url.query_pairs_mut();
            let mut has_authuser = false;
            for (k, v) in query {
                if *k == "authuser" {
                    has_authuser = true;
                }
                qp.append_pair(k, v);
            }
            if !has_authuser {
                qp.append_pair("authuser", "0");
            }
        }

        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(
            HeaderName::from_static("x-colab-client-agent"),
            HeaderValue::from_static("colab-cli"),
        );
        let auth_val = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|e| ColabApiError::Other(e.to_string()))?;
        headers.insert(AUTHORIZATION, auth_val);

        for (k, v) in extra_headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                headers.insert(hn, hv);
            }
        }

        let mut req = self
            .http
            .request(method.clone(), url)
            .headers(headers)
            .timeout(timeout);
        if let Some(fid) = multipart_file_id {
            let form = multipart::Form::new().text("file_id", fid.to_string());
            req = req.multipart(form);
        } else if method == Method::POST {
            // hyper's HTTP/1.1 client skips setting Content-Length when Body::is_end_stream() is
            // true (empty Vec/Bytes), which causes Google's frontend to reject POST with HTTP 411.
            req = req.header(CONTENT_LENGTH, "0").body(Vec::<u8>::new());
        }

        let resp = req
            .send()
            .await
            .map_err(|e| ColabApiError::RequestFailed(e.to_string()))?;
        let status = resp.status();
        let raw_text = resp
            .text()
            .await
            .map_err(|e| ColabApiError::RequestFailed(e.to_string()))?;

        if status.as_u16() == 412 {
            return Err(ColabApiError::TooManyAssignments(format!(
                "HTTP 412: {raw_text}"
            )));
        }
        if !status.is_success() {
            return Err(ColabApiError::HttpStatus {
                status: status.as_u16(),
                body: raw_text,
            });
        }
        let parsed = parse_colab_xssi_json(&raw_text);
        Ok((status, parsed, raw_text))
    }

    pub async fn get_consumption_user_info(&self) -> Result<ConsumptionUserInfo, ColabApiError> {
        let (_, json, _) = self
            .colab_tunnel_request(
                Method::GET,
                "/tun/m/ccu-info",
                &[],
                &[],
                None,
                Duration::from_secs(20),
            )
            .await?;

        let balance = json
            .get("currentBalance")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let burn = json
            .get("consumptionRateHourly")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        let count = json
            .get("assignmentsCount")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        Ok(ConsumptionUserInfo {
            paid_compute_units_balance: balance,
            consumption_rate_hourly: burn,
            assignments_count: count,
        })
    }

    pub async fn list_assignments(&self) -> Result<Vec<Assignment>, ColabApiError> {
        let (_, json, _) = self
            .colab_tunnel_request(
                Method::GET,
                "/tun/m/assignments",
                &[],
                &[],
                None,
                Duration::from_secs(25),
            )
            .await?;

        let mut out = Vec::new();
        if let Some(arr) = json.get("assignments").and_then(|v| v.as_array()) {
            for item in arr {
                let endpoint = item
                    .get("endpoint")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let accel = item
                    .get("accelerator")
                    .and_then(|v| v.as_str())
                    .unwrap_or("G4")
                    .to_string();
                let variant = item
                    .get("variant")
                    .and_then(|v| v.as_str())
                    .unwrap_or("GPU")
                    .to_string();
                let shape = normalize_shape_name(
                    item.get("shape")
                        .or_else(|| item.get("machineShape"))
                        .and_then(|v| v.as_str()),
                );
                let proxy = item
                    .get("runtimeProxyInfo")
                    .map(parse_proxy_info)
                    .unwrap_or(RuntimeProxyInfo {
                        token: String::new(),
                        url: String::new(),
                        token_expires_at: None,
                    });
                out.push(Assignment {
                    endpoint,
                    accelerator: accel,
                    variant,
                    machine_shape: shape,
                    runtime_proxy_info: proxy,
                });
            }
        }
        Ok(out)
    }

    pub async fn assign(
        &self,
        nbh: &str,
        accelerator: &str,
        shape: Option<&str>,
    ) -> Result<AssignResult, ColabApiError> {
        let mut q = vec![
            ("nbh", nbh),
            ("variant", "GPU"),
            ("accelerator", accelerator),
        ];
        if let Some(sh) = shape {
            q.push(("shape", sh));
        }

        let (_, get_resp, _) = self
            .colab_tunnel_request(
                Method::GET,
                "/tun/m/assign",
                &q,
                &[],
                None,
                Duration::from_secs(60),
            )
            .await?;

        let final_json = if get_resp.get("runtimeProxyInfo").is_some() {
            get_resp
        } else {
            let xsrf = get_resp
                .get("token")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ColabApiError::Other("未能获取实例分配令牌，请检查账号 CU 余额".to_string())
                })?;

            let (_, post_resp, _) = self
                .colab_tunnel_request(
                    Method::POST,
                    "/tun/m/assign",
                    &q,
                    &[("X-Goog-Colab-Token", xsrf)],
                    None,
                    Duration::from_secs(75),
                )
                .await?;
            post_resp
        };

        let endpoint = final_json
            .get("endpoint")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let proxy = final_json
            .get("runtimeProxyInfo")
            .map(parse_proxy_info)
            .unwrap_or(RuntimeProxyInfo {
                token: String::new(),
                url: String::new(),
                token_expires_at: None,
            });
        if endpoint.is_empty() || proxy.url.is_empty() {
            return Err(ColabApiError::Other(
                "Colab assign response missing endpoint or runtimeProxyInfo".to_string(),
            ));
        }
        Ok(AssignResult {
            endpoint,
            runtime_proxy_info: proxy,
        })
    }

    pub async fn unassign(&self, endpoint: &str) -> Result<(), ColabApiError> {
        if endpoint.is_empty() {
            return Ok(());
        }
        let path = format!("/tun/m/unassign/{endpoint}");
        let (_, get_resp, _) = self
            .colab_tunnel_request(Method::GET, &path, &[], &[], None, Duration::from_secs(20))
            .await?;
        if let Some(xsrf) = get_resp
            .get("token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            let _ = self
                .colab_tunnel_request(
                    Method::POST,
                    &path,
                    &[],
                    &[("X-Goog-Colab-Token", xsrf)],
                    None,
                    Duration::from_secs(25),
                )
                .await?;
        }
        Ok(())
    }

    pub async fn unassign_endpoints_and_wait_quota_release(
        &self,
        endpoints: &[String],
        wait_s: f64,
    ) -> usize {
        let mut unique = Vec::new();
        let mut seen = HashSet::new();
        for ep in endpoints {
            if !ep.is_empty() && seen.insert(ep.clone()) {
                unique.push(ep.clone());
            }
        }
        if unique.is_empty() {
            return 0;
        }

        let mut stopped = 0usize;
        for ep in &unique {
            if self.unassign(ep).await.is_ok() {
                stopped += 1;
            }
        }

        if wait_s > 0.0 {
            let deadline = Instant::now() + Duration::from_secs_f64(wait_s);
            let target_set: HashSet<&str> = unique.iter().map(String::as_str).collect();
            while Instant::now() < deadline {
                match self.list_assignments().await {
                    Ok(list) => {
                        let still_active = list
                            .iter()
                            .any(|a| target_set.contains(a.endpoint.as_str()));
                        if !still_active {
                            break;
                        }
                    }
                    Err(_) => break,
                }
                tokio::time::sleep(Duration::from_millis(1500)).await;
            }
        }
        stopped
    }

    pub async fn touch_tunnel_keepalive(&self, endpoint: &str) -> bool {
        if endpoint.is_empty() {
            return false;
        }
        let path = format!("/tun/m/{endpoint}/keep-alive/");
        self.colab_tunnel_request(
            Method::GET,
            &path,
            &[],
            &[("X-Colab-Tunnel", "Google")],
            None,
            Duration::from_secs(12),
        )
        .await
        .is_ok()
    }

    pub async fn propagate_drivefs_credentials(&self, endpoint: &str) -> bool {
        if endpoint.is_empty() {
            return false;
        }
        let path = format!("/tun/m/credentials-propagation/{endpoint}");
        let dry_q = [
            ("authuser", "0"),
            ("authtype", "dfs_ephemeral"),
            ("version", "2"),
            ("dryrun", "true"),
            ("propagate", "true"),
            ("record", "false"),
        ];

        let Ok((_, r_get, _)) = self
            .colab_tunnel_request(
                Method::GET,
                &path,
                &dry_q,
                &[],
                None,
                Duration::from_secs(15),
            )
            .await
        else {
            return false;
        };
        let tok = r_get
            .get("token")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let Ok((_, r_post, _)) = self
            .colab_tunnel_request(
                Method::POST,
                &path,
                &dry_q,
                &[("x-goog-colab-token", tok.as_str())],
                Some("empty.ipynb"),
                Duration::from_secs(15),
            )
            .await
        else {
            return false;
        };
        if !r_post
            .get("success")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return false;
        }

        let prop_q = [
            ("authuser", "0"),
            ("authtype", "dfs_ephemeral"),
            ("version", "2"),
            ("dryrun", "false"),
            ("propagate", "true"),
            ("record", "false"),
        ];
        let tok2 = match self
            .colab_tunnel_request(
                Method::GET,
                &path,
                &prop_q,
                &[],
                None,
                Duration::from_secs(15),
            )
            .await
        {
            Ok((_, r_get2, _)) => r_get2
                .get("token")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&tok)
                .to_string(),
            Err(_) => tok,
        };
        match self
            .colab_tunnel_request(
                Method::POST,
                &path,
                &prop_q,
                &[("x-goog-colab-token", tok2.as_str())],
                Some("empty.ipynb"),
                Duration::from_secs(15),
            )
            .await
        {
            Ok((_, r_prop, _)) => r_prop.get("success").and_then(|v| v.as_bool()) != Some(false),
            Err(_) => false,
        }
    }

    pub async fn sync_sessions(
        &self,
        store: &SessionStore,
    ) -> (BTreeMap<String, SessionState>, Vec<Assignment>) {
        let mut local = store.list();
        for attempt in 0..3 {
            match self.list_assignments().await {
                Ok(assignments) => {
                    let active_eps: HashSet<&str> =
                        assignments.iter().map(|a| a.endpoint.as_str()).collect();
                    let stale_names: Vec<String> = local
                        .iter()
                        .filter(|(_, s)| {
                            !s.endpoint.is_empty() && !active_eps.contains(s.endpoint.as_str())
                        })
                        .map(|(n, _)| n.clone())
                        .collect();
                    for name in stale_names {
                        local.remove(&name);
                        store.remove(&name);
                    }
                    return (local, assignments);
                }
                Err(_) => {
                    if attempt == 2 {
                        return (local, Vec::new());
                    }
                    tokio::time::sleep(Duration::from_millis(1200)).await;
                }
            }
        }
        (local, Vec::new())
    }

    pub async fn sync_and_adopt_sessions(
        &self,
        store: &SessionStore,
    ) -> (BTreeMap<String, SessionState>, Vec<Assignment>) {
        let (mut local_sessions, assignments) = self.sync_sessions(store).await;
        let ep_map: BTreeMap<&str, &Assignment> = assignments
            .iter()
            .map(|a| (a.endpoint.as_str(), a))
            .collect();

        if local_sessions.is_empty() && !assignments.is_empty() {
            let a0 = &assignments[0];
            let s_auto = session_from_assignment(a0, "easycolab", None);
            store.add(s_auto.clone());
            local_sessions.insert("easycolab".to_string(), s_auto);
        }

        for s in local_sessions.values_mut() {
            let mut changed = false;
            if let Some(a) = ep_map.get(s.endpoint.as_str()) {
                if s.token != a.runtime_proxy_info.token || s.url != a.runtime_proxy_info.url {
                    changed = true;
                }
                s.token = a.runtime_proxy_info.token.clone();
                s.url = a.runtime_proxy_info.url.clone();
                s.token_expires_at = a.runtime_proxy_info.token_expires_at.clone();
            }
            if s.session_id.as_deref().unwrap_or("").is_empty() {
                s.session_id = Some(Uuid::new_v4().simple().to_string());
                changed = true;
            }
            if changed {
                store.add(s.clone());
            }
        }
        (local_sessions, assignments)
    }

    fn proxy_headers(&self, token: &str) -> Result<HeaderMap> {
        let mut h = HeaderMap::new();
        h.insert(ACCEPT, HeaderValue::from_static("application/json"));
        h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        h.insert(
            HeaderName::from_static("x-colab-client-agent"),
            HeaderValue::from_static("vscode"),
        );
        h.insert(
            HeaderName::from_static("x-colab-runtime-proxy-token"),
            HeaderValue::from_str(token)?,
        );
        h.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}"))?,
        );
        Ok(h)
    }

    pub async fn wait_for_runtime_ready(&self, session: &SessionState, timeout_s: u64) -> bool {
        let base = session.url.trim_end_matches('/');
        let probe_url = format!("{base}/api/kernels");
        let Ok(headers) = self.proxy_headers(&session.token) else {
            return false;
        };
        let deadline = Instant::now() + Duration::from_secs(timeout_s);
        let mut not_found_count = 0u32;

        while Instant::now() < deadline {
            if let Ok(resp) = self
                .http
                .get(&probe_url)
                .headers(headers.clone())
                .query(&[
                    ("authuser", "0"),
                    ("colab-runtime-proxy-token", session.token.as_str()),
                ])
                .timeout(Duration::from_secs(8))
                .send()
                .await
            {
                let code = resp.status().as_u16();
                if code == 200 {
                    return true;
                }
                if code == 404 || code == 410 {
                    not_found_count += 1;
                    if not_found_count >= 2 {
                        return false;
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        false
    }

    pub async fn upload_file(
        &self,
        session: &SessionState,
        data: &[u8],
        remote_path: &str,
    ) -> Result<()> {
        let clean_remote = remote_path.trim_start_matches('/');
        let base = session.url.trim_end_matches('/');
        let url = format!("{base}/api/contents/{clean_remote}");
        let headers = self.proxy_headers(&session.token)?;
        let filename = clean_remote.rsplit('/').next().unwrap_or(clean_remote);

        let payload = json!({
            "name": filename,
            "path": clean_remote,
            "type": "file",
            "format": "base64",
            "content": STANDARD.encode(data),
            "chunk": 1,
        });

        let resp = self
            .http
            .put(&url)
            .headers(headers)
            .query(&[
                ("authuser", "0"),
                ("colab-runtime-proxy-token", session.token.as_str()),
            ])
            .json(&payload)
            .timeout(Duration::from_secs(45))
            .send()
            .await
            .context("Failed to upload file to Colab contents API")?;
        if !resp.status().is_success() {
            let code = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            return Err(anyhow!("Upload {clean_remote} failed HTTP {code}: {text}"));
        }
        Ok(())
    }

    pub async fn resolve_or_start_remote_kernel(
        &self,
        session: &mut SessionState,
        store: &SessionStore,
        timeout_s: f64,
    ) -> Result<String, ColabApiError> {
        let base = session.url.trim_end_matches('/');
        if base.is_empty() || session.token.is_empty() {
            return Err(ColabApiError::Other(
                "Session missing runtime proxy URL or token".to_string(),
            ));
        }
        let headers = self
            .proxy_headers(&session.token)
            .map_err(|e| ColabApiError::Other(e.to_string()))?;
        let params = [
            ("authuser", "0"),
            ("colab-runtime-proxy-token", session.token.as_str()),
        ];

        let resp = self
            .http
            .get(format!("{base}/api/kernels"))
            .headers(headers.clone())
            .query(&params)
            .timeout(Duration::from_secs_f64(timeout_s))
            .send()
            .await
            .map_err(|e| ColabApiError::RequestFailed(e.to_string()))?;

        let code = resp.status().as_u16();
        if code == 401 || code == 403 {
            return Err(ColabApiError::ProxyAuthExpired(code));
        }
        if code != 200 {
            return Err(ColabApiError::Other(format!(
                "GET /api/kernels returned HTTP {code}"
            )));
        }

        let kernels: Value = resp.json().await.unwrap_or(Value::Array(vec![]));
        let mut active_kid: Option<String> = None;
        if let Some(arr) = kernels.as_array() {
            let known_ids: Vec<String> = arr
                .iter()
                .filter_map(|k| {
                    k.get("id")
                        .and_then(|v| v.as_str())
                        .map(ToString::to_string)
                })
                .collect();
            if !known_ids.is_empty() {
                if let Some(cur) = session.kernel_id.as_deref() {
                    if known_ids.iter().any(|k| k == cur) {
                        active_kid = Some(cur.to_string());
                    }
                }
                if active_kid.is_none() {
                    active_kid = Some(known_ids[0].clone());
                }
            }
        }

        let kid = if let Some(existing) = active_kid {
            existing
        } else {
            let pr = self
                .http
                .post(format!("{base}/api/kernels"))
                .headers(headers)
                .query(&params)
                .json(&json!({ "name": "python3" }))
                .timeout(Duration::from_secs_f64(timeout_s))
                .send()
                .await
                .map_err(|e| ColabApiError::RequestFailed(e.to_string()))?;
            let pcode = pr.status().as_u16();
            if pcode == 401 || pcode == 403 {
                return Err(ColabApiError::ProxyAuthExpired(pcode));
            }
            if pcode != 200 && pcode != 201 {
                return Err(ColabApiError::Other(format!(
                    "POST /api/kernels returned HTTP {pcode}"
                )));
            }
            let pdata: Value = pr.json().await.unwrap_or(Value::Null);
            pdata
                .get("id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ColabApiError::Other("Unable to obtain remote Jupyter kernel_id".to_string())
                })?
                .to_string()
        };

        let mut changed = false;
        if session.kernel_id.as_deref() != Some(kid.as_str()) {
            session.kernel_id = Some(kid.clone());
            changed = true;
        }
        if session.session_id.as_deref().unwrap_or("").is_empty() {
            session.session_id = Some(Uuid::new_v4().simple().to_string());
            changed = true;
        }
        if changed {
            store.add(session.clone());
        }
        Ok(kid)
    }

    pub async fn start_fresh_kernel(
        &self,
        session: &SessionState,
        timeout_s: f64,
    ) -> Result<String> {
        let base = session.url.trim_end_matches('/');
        let headers = self.proxy_headers(&session.token)?;
        let pr = self
            .http
            .post(format!("{base}/api/kernels"))
            .headers(headers)
            .query(&[
                ("authuser", "0"),
                ("colab-runtime-proxy-token", session.token.as_str()),
            ])
            .json(&json!({ "name": "python3" }))
            .timeout(Duration::from_secs_f64(timeout_s))
            .send()
            .await?;
        let pcode = pr.status().as_u16();
        if pcode != 200 && pcode != 201 {
            return Err(anyhow!("POST /api/kernels returned HTTP {pcode}"));
        }
        let pdata: Value = pr.json().await?;
        let kid = pdata
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("Missing kernel id"))?;
        Ok(kid.to_string())
    }

    pub async fn delete_kernel(&self, session: &SessionState, kernel_id: &str) {
        let base = session.url.trim_end_matches('/');
        if let Ok(headers) = self.proxy_headers(&session.token) {
            let _ = self
                .http
                .delete(format!("{base}/api/kernels/{kernel_id}"))
                .headers(headers)
                .query(&[
                    ("authuser", "0"),
                    ("colab-runtime-proxy-token", session.token.as_str()),
                ])
                .timeout(Duration::from_secs(6))
                .send()
                .await;
        }
    }
}

pub fn session_from_assignment(
    a: &Assignment,
    session_name: &str,
    existing: Option<&SessionState>,
) -> SessionState {
    let same_ep = existing.is_some_and(|e| e.endpoint == a.endpoint);
    let name = existing
        .map(|e| e.name.clone())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| session_name.to_string());
    let kernel_id = if same_ep {
        existing.and_then(|e| e.kernel_id.clone())
    } else {
        None
    };
    let session_id = if same_ep {
        existing
            .and_then(|e| e.session_id.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| Uuid::new_v4().simple().to_string())
    } else {
        Uuid::new_v4().simple().to_string()
    };

    SessionState {
        name,
        token: a.runtime_proxy_info.token.clone(),
        url: a.runtime_proxy_info.url.clone(),
        endpoint: a.endpoint.clone(),
        token_expires_at: a.runtime_proxy_info.token_expires_at.clone(),
        kernel_id,
        session_id: Some(session_id),
        variant: Some("GPU".to_string()),
        accelerator: Some(a.accelerator.clone()),
        machine_shape: Some(a.machine_shape.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_colab_xssi_json() {
        let raw = ")]}'\n{\"currentBalance\": 12.34, \"assignmentsCount\": 1}";
        let parsed = parse_colab_xssi_json(raw);
        assert_eq!(parsed["currentBalance"], 12.34);
        assert_eq!(parsed["assignmentsCount"], 1);
        assert_eq!(parse_colab_xssi_json(""), json!({}));
    }

    #[test]
    fn test_web_safe_notebook_hash() {
        let h = web_safe_notebook_hash(Uuid::new_v4());
        assert_eq!(h.len(), 44);
        assert!(!h.contains('-'));
        assert!(h.ends_with("........"));
    }

    #[test]
    fn test_resolve_gpu_and_shapes() {
        assert_eq!(resolve_gpu_accel("h100"), "H100");
        assert_eq!(resolve_gpu_accel("unknown"), "G4");
        assert_eq!(candidate_shapes_for_accel("L4"), vec![None]);
        assert_eq!(candidate_shapes_for_accel("G4"), vec![None, Some("hm")]);
        assert_eq!(candidate_shapes_for_accel("A100"), vec![Some("hm"), None]);
    }

    #[tokio::test]
    async fn test_empty_post_sends_content_length_zero() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let n = socket.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req_raw = String::from_utf8_lossy(&buf).to_string();
            let has_content_length_zero = req_raw
                .lines()
                .any(|line| line.eq_ignore_ascii_case("content-length: 0"));
            let resp = if has_content_length_zero {
                let body = ")]}'\n{\"endpoint\":\"m-s-test\"}";
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            } else {
                let body = "POST requests require a Content-length header.";
                format!(
                    "HTTP/1.1 411 Length Required\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            };
            socket.write_all(resp.as_bytes()).await.unwrap();
            req_raw
        });

        let http = Client::builder().no_proxy().build().unwrap();
        let client = ColabClient::new(http, BridgePaths::resolve());
        let (status, json, _) = client
            .colab_tunnel_request_to_base(
                &format!("http://{addr}"),
                "test-bearer-token",
                Method::POST,
                "/tun/m/assign",
                &[("variant", "GPU"), ("accelerator", "T4")],
                &[("X-Goog-Colab-Token", "xsrf-token")],
                None,
                Duration::from_secs(5),
            )
            .await
            .expect("empty POST must include Content-Length: 0 and succeed");

        let captured = server.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["endpoint"], "m-s-test");
        assert!(
            captured
                .lines()
                .any(|line| line.eq_ignore_ascii_case("content-length: 0")),
            "expected Content-Length: 0 header in raw HTTP request:\n{captured}"
        );
    }
}
