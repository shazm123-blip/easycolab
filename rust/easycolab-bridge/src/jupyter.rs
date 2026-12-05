use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::ServerName;
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{
    client_async, connect_async_tls_with_config, Connector, MaybeTlsStream, WebSocketStream,
};
use url::Url;
use uuid::Uuid;

use crate::auth::SessionState;
use crate::colab::ColabClient;

pub enum WsStream {
    Direct(WebSocketStream<MaybeTlsStream<TcpStream>>),
    ProxiedTls(WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>),
    ProxiedPlain(WebSocketStream<TcpStream>),
}

impl WsStream {
    async fn send(&mut self, msg: Message) -> Result<()> {
        match self {
            Self::Direct(s) => s.send(msg).await.map_err(Into::into),
            Self::ProxiedTls(s) => s.send(msg).await.map_err(Into::into),
            Self::ProxiedPlain(s) => s.send(msg).await.map_err(Into::into),
        }
    }

    async fn next(
        &mut self,
    ) -> Option<std::result::Result<Message, tokio_tungstenite::tungstenite::Error>> {
        match self {
            Self::Direct(s) => s.next().await,
            Self::ProxiedTls(s) => s.next().await,
            Self::ProxiedPlain(s) => s.next().await,
        }
    }

    pub async fn close(&mut self) {
        let _ = match self {
            Self::Direct(s) => s.close(None).await,
            Self::ProxiedTls(s) => s.close(None).await,
            Self::ProxiedPlain(s) => s.close(None).await,
        };
    }
}

fn build_tls_config() -> Arc<rustls::ClientConfig> {
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Arc::new(cfg)
}

fn should_bypass_proxy(host: &str) -> bool {
    let no_proxy = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .unwrap_or_default();
    let lower_host = host.to_ascii_lowercase();
    if lower_host == "127.0.0.1" || lower_host == "localhost" || lower_host == "::1" {
        return true;
    }
    for entry in no_proxy.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if entry == "*" {
            return true;
        }
        let pat = entry.trim_start_matches('.').to_ascii_lowercase();
        if lower_host == pat || lower_host.ends_with(&format!(".{pat}")) {
            return true;
        }
    }
    false
}

fn resolve_proxy_for_ws(target_host: &str) -> Option<String> {
    if should_bypass_proxy(target_host) {
        return None;
    }
    for key in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

async fn connect_via_http_proxy<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    target_host: &str,
    target_port: u16,
) -> Result<S> {
    let connect_req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    stream.write_all(connect_req.as_bytes()).await?;
    stream.flush().await?;

    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(anyhow!("Proxy closed during CONNECT handshake"));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if buf.len() > 16384 {
            return Err(anyhow!("Proxy CONNECT response too large"));
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let first_line = head.lines().next().unwrap_or("");
    if !first_line.contains(" 200") {
        return Err(anyhow!("Proxy CONNECT rejected: {first_line}"));
    }
    Ok(stream)
}

pub fn build_ws_url(session: &SessionState, kernel_id: &str) -> Result<String> {
    let base_url = session.url.trim_end_matches('/');
    let ws_base = if let Some(rest) = base_url.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base_url.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        format!("wss://{base_url}")
    };
    let sid = session
        .session_id
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| Uuid::new_v4().simple().to_string());

    let mut url = Url::parse(&format!("{ws_base}/api/kernels/{kernel_id}/channels"))?;
    url.query_pairs_mut()
        .append_pair("session_id", &sid)
        .append_pair("token", &session.token)
        .append_pair("colab-runtime-proxy-token", &session.token)
        .append_pair("authuser", "0");
    Ok(url.to_string())
}

pub async fn open_colab_proxy_ws(
    session: &SessionState,
    kernel_id: &str,
    timeout_s: f64,
) -> Result<WsStream> {
    let ws_url_str = build_ws_url(session, kernel_id)?;
    let parsed_ws = Url::parse(&ws_url_str)?;
    let target_host = parsed_ws
        .host_str()
        .ok_or_else(|| anyhow!("Missing WS host"))?
        .to_string();
    let target_port =
        parsed_ws
            .port()
            .unwrap_or_else(|| if parsed_ws.scheme() == "wss" { 443 } else { 80 });
    let origin = session.url.trim_end_matches('/').to_string();

    let mut req = ws_url_str.into_client_request()?;
    let headers = req.headers_mut();
    headers.insert(
        "X-Colab-Runtime-Proxy-Token",
        HeaderValue::from_str(&session.token)?,
    );
    headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {}", session.token))?,
    );
    headers.insert("X-Colab-Client-Agent", HeaderValue::from_static("vscode"));
    headers.insert("User-Agent", HeaderValue::from_static("EasyColab/2.0"));
    if !origin.is_empty() {
        headers.insert("Origin", HeaderValue::from_str(&origin)?);
    }

    let tls_cfg = build_tls_config();
    let dur = Duration::from_secs_f64(timeout_s.max(5.0));

    if let Some(proxy_raw) = resolve_proxy_for_ws(&target_host) {
        if let Ok(proxy_url) = Url::parse(&proxy_raw) {
            if let Some(p_host) = proxy_url.host_str() {
                let p_port = proxy_url.port().unwrap_or(8080);
                let tcp = tokio::time::timeout(dur, TcpStream::connect((p_host, p_port)))
                    .await
                    .context("Proxy TCP connect timed out")??;
                let _ = tcp.set_nodelay(true);
                let tunneled = tokio::time::timeout(
                    dur,
                    connect_via_http_proxy(tcp, &target_host, target_port),
                )
                .await
                .context("Proxy CONNECT timed out")??;

                if parsed_ws.scheme() == "wss" {
                    let sni = ServerName::try_from(target_host.clone())?;
                    let connector = TlsConnector::from(tls_cfg);
                    let tls_stream = tokio::time::timeout(dur, connector.connect(sni, tunneled))
                        .await
                        .context("TLS handshake over proxy timed out")??;
                    let (ws, _) = tokio::time::timeout(dur, client_async(req, tls_stream))
                        .await
                        .context("WS handshake over proxy timed out")??;
                    return Ok(WsStream::ProxiedTls(ws));
                } else {
                    let (ws, _) = tokio::time::timeout(dur, client_async(req, tunneled))
                        .await
                        .context("WS handshake over proxy timed out")??;
                    return Ok(WsStream::ProxiedPlain(ws));
                }
            }
        }
    }

    let connector = Connector::Rustls(tls_cfg);
    let (ws, _) = tokio::time::timeout(
        dur,
        connect_async_tls_with_config(req, None, false, Some(connector)),
    )
    .await
    .context("WebSocket connect timed out")??;
    Ok(WsStream::Direct(ws))
}

pub fn decode_ws_message(msg: &Message) -> Option<Value> {
    match msg {
        Message::Text(txt) => serde_json::from_str::<Value>(txt.as_str()).ok(),
        Message::Binary(bytes) => {
            if let Ok(v) = serde_json::from_slice::<Value>(bytes) {
                return Some(v);
            }
            // Jupyter default binary protocol: big-endian u32 nbufs + offsets
            if bytes.len() < 12 {
                return None;
            }
            let nbufs = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
            if nbufs < 1 || bytes.len() < 4 * (nbufs + 1) {
                return None;
            }
            let o0 = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
            let o1 = if nbufs >= 2 {
                u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize
            } else {
                bytes.len()
            };
            if o0 <= o1 && o1 <= bytes.len() {
                serde_json::from_slice::<Value>(&bytes[o0..o1]).ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn build_jupyter_msg(
    channel: &str,
    msg_type: &str,
    session_id: &str,
    msg_id: &str,
    parent_header: Value,
    content: Value,
) -> Value {
    let now_iso = Utc::now().format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string();
    json!({
        "channel": channel,
        "header": {
            "msg_id": msg_id,
            "username": "easycolab",
            "session": session_id,
            "date": now_iso,
            "msg_type": msg_type,
            "version": "5.3",
        },
        "parent_header": parent_header,
        "metadata": {},
        "content": content,
    })
}

pub async fn drain_ws_frames(ws: &mut WsStream, wait_s: f64, stop_on_msg_id: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs_f64(wait_s.max(0.05));
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return stop_on_msg_id.is_empty();
        };
        if rem.is_zero() {
            return stop_on_msg_id.is_empty();
        }
        let step = rem.min(Duration::from_secs(1));
        match tokio::time::timeout(step, ws.next()).await {
            Ok(Some(Ok(msg))) => match msg {
                Message::Close(_) => return false,
                Message::Ping(payload) => {
                    let _ = ws.send(Message::Pong(payload)).await;
                }
                Message::Text(ref txt) => {
                    if !stop_on_msg_id.is_empty()
                        && txt.contains(stop_on_msg_id)
                        && txt.contains("\"execute_reply\"")
                    {
                        return true;
                    }
                }
                Message::Binary(_) if !stop_on_msg_id.is_empty() => {
                    if let Some(val) = decode_ws_message(&msg) {
                        let p_id = val
                            .get("parent_header")
                            .and_then(|h| h.get("msg_id"))
                            .and_then(|v| v.as_str());
                        let m_type = val
                            .get("msg_type")
                            .or_else(|| val.get("header").and_then(|h| h.get("msg_type")))
                            .and_then(|v| v.as_str());
                        if p_id == Some(stop_on_msg_id) && m_type == Some("execute_reply") {
                            return true;
                        }
                    }
                }
                _ => {}
            },
            Ok(Some(Err(_))) | Ok(None) => return false,
            Err(_) => {
                if Instant::now() >= deadline {
                    return stop_on_msg_id.is_empty();
                }
                continue;
            }
        }
    }
}

pub async fn send_proxy_ws_heartbeat(
    ws: &mut WsStream,
    session_id: &str,
    touch_client_hb: bool,
) -> bool {
    let msg_id = Uuid::new_v4().simple().to_string();
    let hb_file = if touch_client_hb {
        "/tmp/.easycolab_client_hb"
    } else {
        "/tmp/.easycolab_proxy_hb"
    };
    let code = format!("import pathlib; pathlib.Path('{hb_file}').touch(); _easycolab_hb = 1");
    let msg = build_jupyter_msg(
        "shell",
        "execute_request",
        session_id,
        &msg_id,
        json!({}),
        json!({
            "code": code,
            "silent": false,
            "store_history": false,
            "user_expressions": {},
            "allow_stdin": false,
            "stop_on_error": false,
        }),
    );

    if !matches!(
        tokio::time::timeout(
            Duration::from_secs(10),
            ws.send(Message::Ping(b"easycolab".to_vec().into())),
        )
        .await,
        Ok(Ok(()))
    ) {
        return false;
    }
    let payload_str = match serde_json::to_string(&msg) {
        Ok(s) => s,
        Err(_) => return false,
    };
    if !matches!(
        tokio::time::timeout(
            Duration::from_secs(10),
            ws.send(Message::Text(payload_str.into())),
        )
        .await,
        Ok(Ok(()))
    ) {
        return false;
    }
    drain_ws_frames(ws, 2.0, &msg_id).await
}

#[derive(Debug, Clone)]
pub struct KernelOutputItem {
    pub output_type: String,
    pub text: String,
    pub evalue: String,
}

pub async fn execute_code_on_kernel(
    client: Option<&ColabClient>,
    session: &SessionState,
    kernel_id: &str,
    code: &str,
    allow_stdin: bool,
    handle_dfs_hook: bool,
    timeout_s: u64,
) -> Result<Vec<KernelOutputItem>> {
    let sid = session
        .session_id
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| Uuid::new_v4().simple().to_string());
    let mut ws_session = session.clone();
    ws_session.session_id = Some(sid.clone());
    let mut ws = open_colab_proxy_ws(&ws_session, kernel_id, 20.0).await?;
    let msg_id = Uuid::new_v4().simple().to_string();

    let exec_msg = build_jupyter_msg(
        "shell",
        "execute_request",
        &sid,
        &msg_id,
        json!({}),
        json!({
            "code": code,
            "silent": false,
            "store_history": false,
            "user_expressions": {},
            "allow_stdin": allow_stdin,
            "stop_on_error": true,
        }),
    );

    ws.send(Message::Text(serde_json::to_string(&exec_msg)?.into()))
        .await?;

    let mut outputs = Vec::new();
    let mut saw_execute_reply = false;
    let deadline = Instant::now() + Duration::from_secs(timeout_s);

    while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
        if rem.is_zero() {
            break;
        }
        let step = rem.min(Duration::from_secs(25));
        let frame = match tokio::time::timeout(step, ws.next()).await {
            Ok(Some(Ok(msg))) => msg,
            Ok(Some(Err(e))) => {
                ws.close().await;
                return Err(anyhow!("WebSocket error during execute: {e}"));
            }
            Ok(None) => {
                ws.close().await;
                return Err(anyhow!("WebSocket closed before execute_reply"));
            }
            Err(_) => continue,
        };

        match frame {
            Message::Ping(p) => {
                let _ = ws.send(Message::Pong(p)).await;
                continue;
            }
            Message::Close(_) => {
                ws.close().await;
                return Err(anyhow!("WebSocket received Close frame before execute_reply"));
            }
            _ => {}
        }

        let Some(val) = decode_ws_message(&frame) else {
            continue;
        };

        let parent_id = val
            .get("parent_header")
            .and_then(|h| h.get("msg_id"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if parent_id != msg_id {
            continue;
        }

        let msg_type = val
            .get("msg_type")
            .or_else(|| val.get("header").and_then(|h| h.get("msg_type")))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let content = val.get("content").cloned().unwrap_or(Value::Null);

        match msg_type {
            "stream" => {
                let text = content
                    .get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if !text.is_empty() {
                    outputs.push(KernelOutputItem {
                        output_type: "stream".to_string(),
                        text,
                        evalue: String::new(),
                    });
                }
            }
            "error" => {
                let evalue = content
                    .get("evalue")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Execution error")
                    .to_string();
                outputs.push(KernelOutputItem {
                    output_type: "error".to_string(),
                    text: String::new(),
                    evalue,
                });
            }
            "input_request" if allow_stdin => {
                let is_dfs = content
                    .get("prompt")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .contains("dfs_ephemeral")
                    || content
                        .get("request")
                        .and_then(|r| r.get("authType"))
                        .and_then(|v| v.as_str())
                        == Some("dfs_ephemeral");
                if handle_dfs_hook && is_dfs {
                    let colab_msg_id = val
                        .get("metadata")
                        .and_then(|m| m.get("colab_msg_id"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    let propagated = if let Some(c) = client {
                        c.propagate_drivefs_credentials(&session.endpoint).await
                    } else {
                        false
                    };
                    let mut reply_val = json!({
                        "type": "colab_reply",
                        "colab_msg_id": colab_msg_id,
                    });
                    if !propagated {
                        if let Some(obj) = reply_val.as_object_mut() {
                            obj.insert(
                                "error".to_string(),
                                Value::String("Drive authorization not ready silently".to_string()),
                            );
                        }
                    }
                    let reply_id = Uuid::new_v4().simple().to_string();
                    let p_hdr = val.get("header").cloned().unwrap_or(json!({}));
                    let reply_msg = build_jupyter_msg(
                        "stdin",
                        "input_reply",
                        &sid,
                        &reply_id,
                        p_hdr,
                        json!({ "value": reply_val }),
                    );
                    let _ = ws
                        .send(Message::Text(serde_json::to_string(&reply_msg)?.into()))
                        .await;
                } else {
                    let reply_id = Uuid::new_v4().simple().to_string();
                    let p_hdr = val.get("header").cloned().unwrap_or(json!({}));
                    let reply_msg = build_jupyter_msg(
                        "stdin",
                        "input_reply",
                        &sid,
                        &reply_id,
                        p_hdr,
                        json!({ "value": "" }),
                    );
                    let _ = ws
                        .send(Message::Text(serde_json::to_string(&reply_msg)?.into()))
                        .await;
                }
            }
            "colab_request" if allow_stdin && handle_dfs_hook => {
                let auth_type = content
                    .get("request")
                    .and_then(|r| r.get("authType"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if auth_type == "dfs_ephemeral" {
                    let colab_msg_id = val
                        .get("metadata")
                        .and_then(|m| m.get("colab_msg_id"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    let propagated = if let Some(c) = client {
                        c.propagate_drivefs_credentials(&session.endpoint).await
                    } else {
                        false
                    };
                    let mut reply_val = json!({
                        "type": "colab_reply",
                        "colab_msg_id": colab_msg_id,
                    });
                    if !propagated {
                        if let Some(obj) = reply_val.as_object_mut() {
                            obj.insert(
                                "error".to_string(),
                                Value::String("Drive authorization not ready silently".to_string()),
                            );
                        }
                    }
                    let reply_id = Uuid::new_v4().simple().to_string();
                    let p_hdr = val.get("header").cloned().unwrap_or(json!({}));
                    let reply_msg = build_jupyter_msg(
                        "stdin",
                        "input_reply",
                        &sid,
                        &reply_id,
                        p_hdr,
                        json!({ "value": reply_val }),
                    );
                    let _ = ws
                        .send(Message::Text(serde_json::to_string(&reply_msg)?.into()))
                        .await;
                }
            }
            "execute_reply" => {
                saw_execute_reply = true;
                break;
            }
            _ => {}
        }
    }

    ws.close().await;
    if !saw_execute_reply {
        return Err(anyhow!("Kernel execution timed out after {timeout_s}s waiting for execute_reply"));
    }
    Ok(outputs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_ws_url_includes_token_and_authuser() {
        let sess = SessionState {
            name: "easycolab".into(),
            token: "proxy_tok_123".into(),
            url: "https://8080-gpu-test.prod.r.colab.dev/".into(),
            endpoint: "m-s-test".into(),
            token_expires_at: None,
            kernel_id: Some("kid-1".into()),
            session_id: Some("sid-1".into()),
            variant: None,
            accelerator: None,
            machine_shape: None,
        };
        let ws_url = build_ws_url(&sess, "kid-1").unwrap();
        assert!(
            ws_url.starts_with("wss://8080-gpu-test.prod.r.colab.dev/api/kernels/kid-1/channels?")
        );
        assert!(ws_url.contains("colab-runtime-proxy-token=proxy_tok_123"));
        assert!(ws_url.contains("token=proxy_tok_123"));
        assert!(ws_url.contains("authuser=0"));
        assert!(ws_url.contains("session_id=sid-1"));
    }

    #[test]
    fn test_decode_jupyter_binary_frame() {
        let header_json = br#"{"msg_type":"execute_reply","parent_header":{"msg_id":"m1"}}"#;
        let mut frame = Vec::new();
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&8u32.to_be_bytes());
        frame.extend_from_slice(header_json);
        let decoded = decode_ws_message(&Message::Binary(frame.into())).unwrap();
        assert_eq!(decoded["msg_type"], "execute_reply");
    }
}
