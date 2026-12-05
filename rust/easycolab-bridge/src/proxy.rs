use std::io::{self, BufRead};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use url::Url;

const MAX_HEADER_BYTES: usize = 1024 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

fn is_allowed_local_origin(val: &str, local_port: Option<u16>) -> bool {
    let Ok(parsed) = Url::parse(val.trim()) else {
        return false;
    };
    if parsed.scheme() != "http" {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_ok = matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "[::1]" | "::1"
    );
    if !host_ok {
        return false;
    }
    if let Some(expected_port) = local_port {
        if parsed.port_or_known_default() != Some(expected_port) {
            return false;
        }
    }
    (parsed.path().is_empty() || parsed.path() == "/")
        && parsed.query().is_none()
        && parsed.fragment().is_none()
}

/// Rewrite incoming HTTP/1.x request headers for the authenticated upstream.
///
/// Enforces local-origin CSRF/CSWSH checks before injecting Basic Auth.
pub fn rewrite_request_head(
    raw_head: &[u8],
    target_scheme: &str,
    target_netloc: &str,
    basic_token: &str,
    local_port: Option<u16>,
) -> Result<(Vec<u8>, bool)> {
    if raw_head.is_empty() {
        return Ok((raw_head.to_vec(), false));
    }

    let text: String = raw_head.iter().map(|&b| b as char).collect();
    let mut lines = text.split("\r\n");
    let Some(request_line) = lines.next() else {
        return Ok((raw_head.to_vec(), false));
    };

    let target_origin = format!("{target_scheme}://{target_netloc}");
    let mut is_websocket = false;
    let mut has_origin = false;
    let mut connection_val = String::new();
    let mut kept_headers: Vec<String> = Vec::new();

    for line in lines {
        let Some((raw_name, raw_value)) = line.split_once(':') else {
            continue;
        };
        let name = raw_name.trim();
        let val = raw_value.trim();
        let low = name.to_ascii_lowercase();

        if low == "sec-fetch-site" {
            if val.eq_ignore_ascii_case("cross-site") {
                return Err(anyhow!("Cross-site request blocked"));
            }
            continue;
        }
        if low == "upgrade" && val.eq_ignore_ascii_case("websocket") {
            is_websocket = true;
        }
        if low == "connection" {
            connection_val = val.to_string();
            continue;
        }
        if matches!(
            low.as_str(),
            "host" | "authorization" | "proxy-connection" | "sec-fetch-site" | "connection"
        ) {
            continue;
        }
        if low == "origin" {
            if !is_allowed_local_origin(val, local_port) {
                return Err(anyhow!("Foreign origin blocked: {val}"));
            }
            has_origin = true;
            kept_headers.push(format!("Origin: {target_origin}"));
            continue;
        }
        if low == "referer" {
            let rewritten = rewrite_referer(val, target_scheme, target_netloc, &target_origin);
            kept_headers.push(format!("Referer: {rewritten}"));
            continue;
        }
        kept_headers.push(format!("{name}: {val}"));
    }

    kept_headers.push(format!("Host: {target_netloc}"));
    kept_headers.push(format!("Authorization: Basic {basic_token}"));
    if is_websocket {
        if !has_origin {
            kept_headers.push(format!("Origin: {target_origin}"));
        }
        let conn = if connection_val.is_empty() {
            "Upgrade"
        } else {
            &connection_val
        };
        kept_headers.push(format!("Connection: {conn}"));
    } else {
        kept_headers.push("Connection: close".to_string());
    }

    let mut out_parts = Vec::with_capacity(kept_headers.len() + 3);
    out_parts.push(request_line.to_string());
    out_parts.extend(kept_headers);
    out_parts.push(String::new());
    out_parts.push(String::new());
    let joined = out_parts.join("\r\n");
    let bytes: Vec<u8> = joined.chars().map(|c| c as u8).collect();
    Ok((bytes, is_websocket))
}

fn rewrite_response_head_close(raw_head: &[u8]) -> Vec<u8> {
    if raw_head.is_empty() {
        return Vec::new();
    }
    let text: String = raw_head.iter().map(|&b| b as char).collect();
    let mut lines = text.split("\r\n");
    let Some(status_line) = lines.next() else {
        return raw_head.to_vec();
    };
    let mut kept_headers: Vec<String> = Vec::new();
    for line in lines {
        let Some((raw_name, raw_value)) = line.split_once(':') else {
            continue;
        };
        let name = raw_name.trim();
        let val = raw_value.trim();
        let low = name.to_ascii_lowercase();
        if matches!(low.as_str(), "connection" | "keep-alive" | "proxy-connection") {
            continue;
        }
        kept_headers.push(format!("{name}: {val}"));
    }
    kept_headers.push("Connection: close".to_string());
    let mut out_parts = Vec::with_capacity(kept_headers.len() + 3);
    out_parts.push(status_line.to_string());
    out_parts.extend(kept_headers);
    out_parts.push(String::new());
    out_parts.push(String::new());
    out_parts.join("\r\n").chars().map(|c| c as u8).collect()
}

async fn write_bad_gateway(client: &mut TcpStream) {
    let _ = client
        .write_all(
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Gateway",
        )
        .await;
    let _ = client.shutdown().await;
}

fn rewrite_referer(
    val: &str,
    target_scheme: &str,
    target_netloc: &str,
    target_origin: &str,
) -> String {
    if let Ok(parsed) = Url::parse(val) {
        let mut rebuilt = format!("{target_scheme}://{target_netloc}{}", parsed.path());
        if let Some(q) = parsed.query() {
            rebuilt.push('?');
            rebuilt.push_str(q);
        }
        if let Some(frag) = parsed.fragment() {
            rebuilt.push('#');
            rebuilt.push_str(frag);
        }
        rebuilt
    } else if val.starts_with('/') {
        format!("{target_origin}{val}")
    } else {
        target_origin.to_string()
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn read_http_head<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut temp = [0u8; 4096];

    loop {
        if let Some(pos) = find_header_end(&buf) {
            let head = buf[..pos].to_vec();
            let leftover = buf[pos + 4..].to_vec();
            return Ok((head, leftover));
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(anyhow!("HTTP header exceeded {MAX_HEADER_BYTES} bytes"));
        }
        let n = tokio::time::timeout(HEADER_READ_TIMEOUT, reader.read(&mut temp))
            .await
            .context("timed out waiting for HTTP headers")??;
        if n == 0 {
            return Err(anyhow!("client closed before completing HTTP headers"));
        }
        buf.extend_from_slice(&temp[..n]);
    }
}

/// Pipe a client stream to an already-connected upstream stream after rewriting
/// the HTTP/1.x request head and forwarding any already-buffered body bytes.
#[cfg(test)]
pub async fn pipe_client_to_upstream<C, S>(
    mut client: C,
    mut upstream: S,
    target_scheme: &str,
    target_netloc: &str,
    basic_token: &str,
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (head_only, leftover) = read_http_head(&mut client).await?;
    let (rewritten_head, is_ws) =
        rewrite_request_head(&head_only, target_scheme, target_netloc, basic_token, None)?;

    upstream.write_all(&rewritten_head).await?;
    if !leftover.is_empty() {
        upstream.write_all(&leftover).await?;
    }
    upstream.flush().await?;

    forward_duplex(client, upstream, is_ws).await
}

async fn handle_client_tcp(
    mut client: TcpStream,
    target_scheme: String,
    target_host: String,
    target_port: u16,
    target_netloc: String,
    basic_token: String,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    local_port: u16,
) {
    let _ = client.set_nodelay(true);

    let (head_only, leftover) = match read_http_head(&mut client).await {
        Ok(res) => res,
        Err(_) => return,
    };

    let (rewritten_head, is_ws) = match rewrite_request_head(
        &head_only,
        &target_scheme,
        &target_netloc,
        &basic_token,
        Some(local_port),
    ) {
        Ok(res) => res,
        Err(_) => {
            let _ = client
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nForbidden",
                )
                .await;
            let _ = client.shutdown().await;
            return;
        }
    };

    let tcp = match tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        TcpStream::connect((target_host.as_str(), target_port)),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        _ => {
            write_bad_gateway(&mut client).await;
            return;
        }
    };
    let _ = tcp.set_nodelay(true);

    if let Some(cfg) = tls_config {
        let server_name = match ServerName::try_from(target_host.clone()) {
            Ok(name) => name,
            Err(_) => {
                write_bad_gateway(&mut client).await;
                return;
            }
        };
        let connector = TlsConnector::from(cfg);
        let mut tls_stream = match tokio::time::timeout(
            UPSTREAM_CONNECT_TIMEOUT,
            connector.connect(server_name, tcp),
        )
        .await
        {
            Ok(Ok(s)) => s,
            _ => {
                write_bad_gateway(&mut client).await;
                return;
            }
        };
        if tls_stream.write_all(&rewritten_head).await.is_err() {
            return;
        }
        if !leftover.is_empty() && tls_stream.write_all(&leftover).await.is_err() {
            return;
        }
        if tls_stream.flush().await.is_err() {
            return;
        }
        let _ = forward_duplex(client, tls_stream, is_ws).await;
    } else {
        let mut plain = tcp;
        if plain.write_all(&rewritten_head).await.is_err() {
            return;
        }
        if !leftover.is_empty() && plain.write_all(&leftover).await.is_err() {
            return;
        }
        if plain.flush().await.is_err() {
            return;
        }
        let _ = forward_duplex(client, plain, is_ws).await;
    }
}

async fn forward_duplex<C, S>(client: C, upstream: S, is_websocket: bool) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut c_read, mut c_write) = tokio::io::split(client);
    let (mut u_read, mut u_write) = tokio::io::split(upstream);

    let mut t_c2s = tokio::spawn(async move {
        let res = tokio::io::copy(&mut c_read, &mut u_write).await;
        if is_websocket {
            let _ = u_write.shutdown().await;
        }
        res
    });
    let mut t_s2c = tokio::spawn(async move {
        let res = if !is_websocket {
            match read_http_head(&mut u_read).await {
                Ok((resp_head, resp_leftover)) => {
                    let rewritten = rewrite_response_head_close(&resp_head);
                    if let Err(e) = c_write.write_all(&rewritten).await {
                        Err(e)
                    } else if !resp_leftover.is_empty() && c_write.write_all(&resp_leftover).await.is_err() {
                        Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "client write failed"))
                    } else {
                        let _ = c_write.flush().await;
                        tokio::io::copy(&mut u_read, &mut c_write).await
                    }
                }
                Err(_) => Ok(0),
            }
        } else {
            tokio::io::copy(&mut u_read, &mut c_write).await
        };
        let _ = c_write.shutdown().await;
        res
    });

    tokio::select! {
        _ = &mut t_s2c => {
            t_c2s.abort();
            let _ = t_c2s.await;
        }
        _ = &mut t_c2s => {
            if is_websocket {
                t_s2c.abort();
                let _ = t_s2c.await;
            } else {
                let _ = tokio::time::timeout(Duration::from_secs(30), &mut t_s2c).await;
            }
        }
    }
    Ok(())
}

fn build_tls_client_config() -> Arc<rustls::ClientConfig> {
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Arc::new(config)
}

fn parse_target_url(target_url: &str) -> Result<(String, String, u16, String)> {
    let parsed = Url::parse(target_url.trim())
        .with_context(|| format!("Invalid target URL: {target_url}"))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(anyhow!("Unsupported target URL scheme: {scheme}"));
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| anyhow!("Invalid target URL: {target_url}"))?
        .to_string();
    let port = parsed
        .port()
        .unwrap_or_else(|| if scheme == "https" { 443 } else { 80 });
    let netloc = match parsed.port() {
        Some(explicit_port) => format!("{host}:{explicit_port}"),
        None => host.clone(),
    };
    Ok((scheme, host, port, netloc))
}

pub async fn run_proxy(target_url: &str, password: &str, listen_port: u16) -> Result<()> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    let (scheme, host, port, netloc) = parse_target_url(target_url)?;
    let tls_config = if scheme == "https" {
        Some(build_tls_client_config())
    } else {
        None
    };
    let basic_token = STANDARD.encode(format!("easycolab:{password}").as_bytes());

    let listener = TcpListener::bind(("127.0.0.1", listen_port)).await?;
    let bound_port = listener.local_addr()?.port();
    println!("PROXY_READY:{bound_port}");
    use std::io::Write;
    let _ = io::stdout().flush();

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            _ = &mut ctrl_c => {
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let scheme_c = scheme.clone();
                        let host_c = host.clone();
                        let netloc_c = netloc.clone();
                        let token_c = basic_token.clone();
                        let tls_c = tls_config.clone();
                        tokio::spawn(handle_client_tcp(
                            stream,
                            scheme_c,
                            host_c,
                            port,
                            netloc_c,
                            token_c,
                            tls_c,
                            bound_port,
                        ));
                    }
                    Err(_) => continue,
                }
            }
        }
    }
    Ok(())
}

pub fn run_proxy_cli(target: String, port: u16, password_stdin: bool) -> i32 {
    let password = if password_stdin {
        let mut line = String::new();
        let stdin = io::stdin();
        let mut handle = stdin.lock();
        if handle.read_line(&mut line).is_err() {
            String::new()
        } else {
            line.trim_end_matches(&['\r', '\n'][..]).to_string()
        }
    } else {
        std::env::var("EASYCOLAB_PROXY_PASSWORD")
            .unwrap_or_default()
            .trim()
            .to_string()
    };

    if password.is_empty() {
        eprintln!("PROXY_ERROR: missing password");
        return 2;
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("PROXY_ERROR: {err}");
            return 1;
        }
    };

    match rt.block_on(run_proxy(&target, &password, port)) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("PROXY_ERROR: {err}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    #[test]
    fn test_rewrite_headers_http_and_websocket() {
        let token = STANDARD.encode(b"easycolab:secret-pw");
        let raw_http = b"GET /api/prompt HTTP/1.1\r\n\
Host: 127.0.0.1:54321\r\n\
Origin: http://127.0.0.1:54321\r\n\
Referer: http://127.0.0.1:54321/?view=1\r\n\
Sec-Fetch-Site: same-origin\r\n\
Connection: keep-alive\r\n";

        let (out_http, is_ws) =
            rewrite_request_head(raw_http, "https", "demo.trycloudflare.com", &token, Some(54321))
                .unwrap();
        assert!(!is_ws);
        let text: String = out_http.iter().map(|&b| b as char).collect();
        assert!(text.contains("Host: demo.trycloudflare.com\r\n"));
        assert!(text.contains(&format!("Authorization: Basic {token}\r\n")));
        assert!(text.contains("Origin: https://demo.trycloudflare.com\r\n"));
        assert!(text.contains("Referer: https://demo.trycloudflare.com/?view=1\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        assert!(!text.contains("Sec-Fetch-Site"));

        let raw_ws = b"GET /ws?clientId=abc HTTP/1.1\r\n\
Host: 127.0.0.1:54321\r\n\
Origin: http://127.0.0.1:54321\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n";
        let (out_ws, is_ws2) =
            rewrite_request_head(raw_ws, "https", "demo.trycloudflare.com", &token, Some(54321))
                .unwrap();
        assert!(is_ws2);
        let ws_text: String = out_ws.iter().map(|&b| b as char).collect();
        assert!(ws_text.contains("Connection: Upgrade\r\n"));
        assert!(ws_text.contains("Origin: https://demo.trycloudflare.com\r\n"));
    }

    #[test]
    fn test_rejects_cross_site_and_foreign_origin() {
        let token = STANDARD.encode(b"easycolab:secret-pw");
        let cross_site = b"POST /api/prompt HTTP/1.1\r\nHost: 127.0.0.1:54321\r\nSec-Fetch-Site: cross-site\r\n";
        assert!(rewrite_request_head(
            cross_site,
            "https",
            "demo.trycloudflare.com",
            &token,
            Some(54321)
        )
        .is_err());

        let foreign_origin = b"POST /api/prompt HTTP/1.1\r\nHost: 127.0.0.1:54321\r\nOrigin: https://evil.example\r\n";
        assert!(rewrite_request_head(
            foreign_origin,
            "https",
            "demo.trycloudflare.com",
            &token,
            Some(54321)
        )
        .is_err());

        let wrong_port = b"POST /api/prompt HTTP/1.1\r\nHost: 127.0.0.1:54321\r\nOrigin: http://127.0.0.1:9999\r\n";
        assert!(rewrite_request_head(
            wrong_port,
            "https",
            "demo.trycloudflare.com",
            &token,
            Some(54321)
        )
        .is_err());
    }

    #[tokio::test]
    async fn test_pipe_client_to_upstream_over_duplex() {
        let token = STANDARD.encode(b"easycolab:pw123");
        let (mut client_peer, client_side) = tokio::io::duplex(8192);
        let (upstream_side, mut upstream_peer) = tokio::io::duplex(8192);

        let token_clone = token.clone();
        let proxy_task = tokio::spawn(async move {
            pipe_client_to_upstream(
                client_side,
                upstream_side,
                "http",
                "127.0.0.1:28188",
                &token_clone,
            )
            .await
        });

        let req = b"POST /api/prompt HTTP/1.1\r\nHost: 127.0.0.1:9999\r\nOrigin: http://127.0.0.1:9999\r\nContent-Length: 12\r\n\r\n{\"prompt\":1}";
        client_peer.write_all(req).await.unwrap();
        client_peer.flush().await.unwrap();

        let mut received = vec![0u8; 1024];
        let mut total = 0usize;
        while total == 0 || !received[..total].ends_with(b"{\"prompt\":1}") {
            let n = upstream_peer.read(&mut received[total..]).await.unwrap();
            assert!(n > 0);
            total += n;
        }
        let upstream_txt = String::from_utf8_lossy(&received[..total]);
        assert!(upstream_txt.contains(&format!("Authorization: Basic {token}\r\n")));
        assert!(upstream_txt.contains("Host: 127.0.0.1:28188\r\n"));
        assert!(upstream_txt.contains("Origin: http://127.0.0.1:28188\r\n"));
        assert!(upstream_txt.ends_with("{\"prompt\":1}"));

        upstream_peer
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 7\r\n\r\nPOST_OK")
            .await
            .unwrap();
        upstream_peer.shutdown().await.unwrap();

        let mut resp = Vec::new();
        client_peer.read_to_end(&mut resp).await.unwrap();
        let resp_txt = String::from_utf8_lossy(&resp);
        assert!(resp_txt.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp_txt.contains("Connection: close\r\n"));
        assert!(!resp_txt.to_ascii_lowercase().contains("connection: keep-alive"));
        assert!(resp_txt.ends_with("\r\n\r\nPOST_OK"));
        proxy_task.await.unwrap().unwrap();
    }
}
