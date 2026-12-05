use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::Result;
use base64::engine::general_purpose::URL_SAFE;
use base64::Engine;
use regex::Regex;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::auth::{
    load_or_build_rclone_drive_conf, write_private_file, SessionState, SessionStore,
};
use crate::colab::ColabClient;
use crate::jupyter::{execute_code_on_kernel, KernelOutputItem};

pub fn extract_rclone_authorize_token_json(raw_text: &str) -> String {
    let Ok(re) = Regex::new(r"(?s)--->\s*(.+?)\s*<---") else {
        return String::new();
    };
    let Some(caps) = re.captures(raw_text) else {
        return String::new();
    };
    let blob = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
    if blob.is_empty() {
        return String::new();
    }

    if blob.starts_with('{') {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(blob) {
            if map
                .get("access_token")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty())
            {
                return serde_json::to_string(&Value::Object(map)).unwrap_or_default();
            }
        }
        return String::new();
    }

    let cleaned: String = blob.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return String::new();
    }
    let mut b64_norm = cleaned.replace('+', "-").replace('/', "_");
    let rem = b64_norm.len() % 4;
    if rem != 0 {
        for _ in 0..(4 - rem) {
            b64_norm.push('=');
        }
    }
    let Ok(decoded_bytes) = URL_SAFE.decode(b64_norm.as_bytes()) else {
        return String::new();
    };
    let Ok(decoded_str) = String::from_utf8(decoded_bytes) else {
        return String::new();
    };
    let Ok(Value::Object(outer)) = serde_json::from_str::<Value>(&decoded_str) else {
        return String::new();
    };

    if let Some(tok_val) = outer.get("token") {
        let tok_obj = match tok_val {
            Value::String(s) => serde_json::from_str::<Value>(s).ok(),
            Value::Object(_) => Some(tok_val.clone()),
            _ => None,
        };
        if let Some(Value::Object(map)) = tok_obj {
            if map
                .get("access_token")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty())
            {
                return serde_json::to_string(&Value::Object(map)).unwrap_or_default();
            }
        }
    }
    if outer
        .get("access_token")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.is_empty())
    {
        return serde_json::to_string(&Value::Object(outer)).unwrap_or_default();
    }
    String::new()
}

pub fn extract_drive_ok_from_outputs(outputs: &[KernelOutputItem]) -> (bool, String) {
    for out in outputs {
        for line in out.text.lines() {
            if let Some(rest) = line.strip_prefix("EASYCOLAB_DRIVE_OK:") {
                return (true, rest.trim().to_string());
            }
        }
    }
    (false, String::new())
}

pub fn extract_drive_fail_from_outputs(outputs: &[KernelOutputItem]) -> String {
    for out in outputs {
        for line in out.text.lines() {
            if let Some(rest) = line.strip_prefix("EASYCOLAB_DRIVE_FAIL:") {
                return rest.trim().to_string();
            }
        }
    }
    String::new()
}

pub async fn exec_isolated_vm_code(
    client: &ColabClient,
    session: &SessionState,
    code: &str,
    timeout_s: u64,
    retries: usize,
) -> Result<Vec<KernelOutputItem>> {
    let max_attempts = retries.max(1);
    let mut last_err = None;
    for attempt in 0..max_attempts {
        match client.start_fresh_kernel(session, 20.0).await {
            Ok(kid) => {
                let res = execute_code_on_kernel(
                    Some(client),
                    session,
                    &kid,
                    code,
                    false,
                    false,
                    timeout_s,
                )
                .await;
                client.delete_kernel(session, &kid).await;
                match res {
                    Ok(outs) => return Ok(outs),
                    Err(e) => {
                        last_err = Some(e);
                    }
                }
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
        if attempt + 1 < max_attempts {
            tokio::time::sleep(Duration::from_millis(1500 * (attempt as u64 + 1))).await;
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("VM execution failed")))
}

fn open_url_in_system_browser(url: &str) {
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return;
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open")
            .arg(trimmed)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
    #[cfg(target_os = "windows")]
    {
        // Use rundll32 directly instead of `cmd /C start` so `&` query separators
        // in OAuth URLs are never interpreted or truncated by cmd.exe.
        let _ = Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", trimmed])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open")
            .arg(trimmed)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

pub async fn mount_rclone_conf_on_vm(
    client: &ColabClient,
    session: &SessionState,
    conf_text: &str,
    log_fn: &mut dyn FnMut(&str),
) -> Result<(bool, String)> {
    if conf_text.is_empty() {
        return Ok((false, "缺少 rclone 配置".to_string()));
    }
    client
        .upload_file(
            session,
            conf_text.as_bytes(),
            "content/.easycolab_rclone.conf",
        )
        .await?;

    let vm_mount_code = r#"
import os, shutil, subprocess, time, contextlib

def _has_mount_entry():
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as mf:
            return any(
                len(ln.split()) >= 2 and ln.split()[1] in ("/content/drive/MyDrive", "/content/drive")
                for ln in mf
            )
    except Exception:
        return False

def _unwedge_drive():
    with contextlib.suppress(Exception):
        subprocess.run(
            ["bash", "-lc", "fusermount3 -uz /content/drive/MyDrive || fusermount -uz /content/drive/MyDrive || umount -l /content/drive/MyDrive || true"],
            check=False,
        )
    with contextlib.suppress(Exception):
        subprocess.run(["pkill", "-9", "-f", "rclone mount easycolab_gdrive:"], check=False)

def _is_real_drive():
    if _has_mount_entry():
        try:
            r = subprocess.run(
                ["timeout", "3", "stat", "/content/drive/MyDrive"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if r.returncode == 0:
                return True
        except Exception:
            pass
        _unwedge_drive()
        return False
    return False

rc_stage = "/content/.easycolab_rclone.conf"
rc_dir = os.path.expanduser("~/.config/rclone")
rc_dst = os.path.join(rc_dir, "rclone.conf")
if os.path.exists(rc_stage):
    os.makedirs(rc_dir, mode=0o700, exist_ok=True)
    shutil.move(rc_stage, rc_dst)
    os.chmod(rc_dst, 0o600)

mount_log_path = "/tmp/.ec_rclone_mount.log"
fail_detail = ""
if not _is_real_drive():
    if not shutil.which("rclone"):
        subprocess.run(
            ["bash", "-lc", "curl -fsSL https://downloads.rclone.org/rclone-current-linux-amd64.zip -o /tmp/rclone.zip && unzip -q -o /tmp/rclone.zip -d /tmp && cp /tmp/rclone-*-linux-amd64/rclone /usr/local/bin/rclone && chmod +x /usr/local/bin/rclone && rm -rf /tmp/rclone*"],
            check=False,
        )
    if not shutil.which("fusermount3"):
        subprocess.run(["apt-get", "update", "-qq"], check=False)
        subprocess.run(["apt-get", "install", "-y", "-qq", "fuse3"], check=False)
        if not shutil.which("fusermount3") and shutil.which("fusermount"):
            with contextlib.suppress(Exception):
                os.symlink(shutil.which("fusermount"), "/usr/local/bin/fusermount3")

    if not shutil.which("rclone"):
        fail_detail = "rclone_not_installed"
    elif not os.path.exists("/dev/fuse"):
        fail_detail = "missing_/dev/fuse"
    elif not shutil.which("fusermount3"):
        fail_detail = "missing_fusermount3"
    else:
        _unwedge_drive()
        os.makedirs("/content/drive/MyDrive", exist_ok=True)
        _mount_cmd = [
            "rclone", "mount", "easycolab_gdrive:", "/content/drive/MyDrive",
            "--config", rc_dst,
            "--vfs-cache-mode", "writes",
            "--vfs-cache-max-size", "2G",
            "--vfs-cache-max-age", "15s",
            "--vfs-write-back", "3s",
            "--bwlimit", "80M:off",
            "--vfs-read-chunk-size", "64M",
            "--vfs-read-chunk-size-limit", "512M",
            "--dir-cache-time", "5m",
            "--poll-interval", "30s",
            "--drive-chunk-size", "128M",
            "--buffer-size", "64M",
            "--allow-non-empty",
        ]
        try:
            _help_res = subprocess.run(["rclone", "mount", "--help"], capture_output=True, text=True, timeout=5, check=False)
            if "--vfs-read-chunk-streams" in ((_help_res.stdout or "") + (_help_res.stderr or "")):
                _mount_cmd.extend(["--vfs-read-chunk-streams", "4"])
        except Exception:
            pass
        with contextlib.suppress(Exception):
            if os.path.exists(mount_log_path):
                os.remove(mount_log_path)
        mlog_f = open(mount_log_path, "wb")
        proc = subprocess.Popen(
            _mount_cmd,
            start_new_session=True,
            stdout=mlog_f,
            stderr=subprocess.STDOUT,
        )
        mlog_f.close()
        for _ in range(90):
            if _has_mount_entry():
                st_r = subprocess.run(
                    ["timeout", "3", "stat", "/content/drive/MyDrive"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
                if st_r.returncode == 0:
                    break
            if proc.poll() is not None:
                break
            time.sleep(0.5)

if _is_real_drive():
    os.makedirs("/content/drive/MyDrive/EasyColab_Models", exist_ok=True)
    os.makedirs("/content/drive/MyDrive/EasyColab_Outputs", exist_ok=True)
    _free_gb = shutil.disk_usage("/content/drive/MyDrive").free / (1024 ** 3)
    print(f"EASYCOLAB_DRIVE_OK:{_free_gb:.1f}", flush=True)
else:
    if not fail_detail and os.path.exists(mount_log_path):
        try:
            _tail = [ln.strip() for ln in open(mount_log_path, "r", errors="replace").read().splitlines() if ln.strip()][-3:]
            if _tail:
                fail_detail = " | ".join(_tail)[:300]
        except Exception:
            pass
    print(f"EASYCOLAB_DRIVE_FAIL:{fail_detail or 'rclone_mount_failed'}", flush=True)
"#;

    let outputs = exec_isolated_vm_code(client, session, vm_mount_code, 120, 3).await?;
    let (ok, free_gb) = extract_drive_ok_from_outputs(&outputs);
    if ok {
        let msg = format!(
            "✅ Google Drive 云盘已自动挂载 (/content/drive/MyDrive，可用空间 {free_gb} GB)！"
        );
        log_fn(&msg);
        return Ok((true, msg));
    }
    let fail_reason = extract_drive_fail_from_outputs(&outputs);
    let err_msg = if fail_reason.is_empty() {
        "⚠️ Google Drive rclone 挂载未成功".to_string()
    } else {
        format!("⚠️ Google Drive rclone 挂载未成功 ({fail_reason})")
    };
    log_fn(&err_msg);
    Ok((false, err_msg))
}

pub async fn try_mount_google_drive_dfs_silent(
    client: &ColabClient,
    store: &SessionStore,
    session: &mut SessionState,
    log_fn: &mut dyn FnMut(&str),
) -> (bool, String) {
    let mount_code = r#"
import os, shutil, urllib.request

def _is_real_drive():
    return (
        os.path.isdir("/content/drive/MyDrive")
        and os.path.exists("/content")
        and os.stat("/content/drive/MyDrive").st_dev != os.stat("/content").st_dev
    )

def _probe_ephem_creds():
    addr = os.environ.get("TBE_EPHEM_CREDS_ADDR", "").strip()
    if not addr:
        return False
    base = addr if addr.startswith(("http://", "https://")) else f"http://{addr}"
    req = urllib.request.Request(
        f"{base.rstrip('/')}/computeMetadata/v1/instance/guest-attributes/auth/user-id",
        headers={"Metadata-Flavor": "Google"},
    )
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=2) as resp:
            return getattr(resp, "status", 0) == 200
    except Exception:
        return False

if not _is_real_drive():
    from google.colab import drive, _message
    if _probe_ephem_creds():
        _orig_br = _message.blocking_request
        _message.blocking_request = lambda *a, **kw: {}
        try:
            drive.mount("/content/drive", timeout_ms=45000)
        finally:
            _message.blocking_request = _orig_br
    else:
        drive.mount("/content/drive", timeout_ms=45000)

if _is_real_drive():
    os.makedirs("/content/drive/MyDrive/EasyColab_Models", exist_ok=True)
    os.makedirs("/content/drive/MyDrive/EasyColab_Outputs", exist_ok=True)
    _free_gb = shutil.disk_usage("/content/drive/MyDrive").free / (1024 ** 3)
    print(f"EASYCOLAB_DRIVE_OK:{_free_gb:.1f}", flush=True)
else:
    print("EASYCOLAB_DRIVE_FAIL:mount_check_failed", flush=True)
"#;

    let mut s_copy = session.clone();
    let res = match run_dfs_mount_once(client, store, &mut s_copy, mount_code, true).await {
        Ok(o) => Ok(o),
        Err(_) => run_dfs_mount_once(client, store, &mut s_copy, mount_code, false).await,
    };
    *session = s_copy;

    if let Ok(outputs) = res {
        let (ok, free_gb) = extract_drive_ok_from_outputs(&outputs);
        if ok {
            let msg = format!(
                "✅ Google Drive 云盘已自动挂载 (/content/drive/MyDrive，可用空间 {free_gb} GB)！"
            );
            log_fn(&msg);
            return (true, msg);
        }
    }
    (false, String::new())
}

async fn run_dfs_mount_once(
    client: &ColabClient,
    store: &SessionStore,
    sess: &mut SessionState,
    mount_code: &str,
    use_saved_kernel: bool,
) -> Result<Vec<KernelOutputItem>> {
    if !use_saved_kernel {
        sess.kernel_id = None;
        sess.session_id = Some(uuid::Uuid::new_v4().simple().to_string());
    } else if sess.session_id.as_deref().unwrap_or("").is_empty() {
        sess.session_id = Some(uuid::Uuid::new_v4().simple().to_string());
    }
    let kid = if let Some(k) = sess.kernel_id.clone().filter(|s| !s.is_empty()) {
        k
    } else {
        let k = client.start_fresh_kernel(sess, 20.0).await?;
        if use_saved_kernel {
            sess.kernel_id = Some(k.clone());
            store.add(sess.clone());
        }
        k
    };
    let outs = execute_code_on_kernel(Some(client), sess, &kid, mount_code, true, true, 50).await;
    if !use_saved_kernel {
        client.delete_kernel(sess, &kid).await;
        sess.kernel_id = None;
    }
    outs
}

pub async fn authorize_rclone_drive_via_loopback(
    client: &ColabClient,
    session: &SessionState,
    log_fn: &mut dyn FnMut(&str),
) -> String {
    let step_a_code = r#"
import os, re, shutil, subprocess, time, urllib.request, urllib.error, contextlib

if not shutil.which("rclone"):
    subprocess.run(
        ["bash", "-lc", "curl -fsSL https://downloads.rclone.org/rclone-current-linux-amd64.zip -o /tmp/rclone.zip && unzip -q -o /tmp/rclone.zip -d /tmp && cp /tmp/rclone-*-linux-amd64/rclone /usr/local/bin/rclone && chmod +x /usr/local/bin/rclone && rm -rf /tmp/rclone*"],
        check=False,
    )

subprocess.run(["bash", "-lc", "pkill -9 -f 'rclone authorize' || true"], check=False)
with contextlib.suppress(Exception):
    if os.path.exists("/tmp/.ec_rc_auth.log"):
        os.remove("/tmp/.ec_rc_auth.log")

log_f = open("/tmp/.ec_rc_auth.log", "wb")
subprocess.Popen(
    ["rclone", "authorize", "drive", "--auth-no-open-browser"],
    stdout=log_f,
    stderr=subprocess.STDOUT,
    start_new_session=True,
)
log_f.close()

auth_local_url = ""
for _ in range(30):
    time.sleep(0.25)
    if os.path.exists("/tmp/.ec_rc_auth.log"):
        txt = open("/tmp/.ec_rc_auth.log", "r", errors="replace").read()
        m = re.search(r"http://127\.0\.0\.1:53682/auth\?state=[^\s]+", txt)
        if m:
            auth_local_url = m.group(0).strip()
            break

if auth_local_url:
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    google_url = ""
    try:
        with opener.open(auth_local_url, timeout=8) as resp:
            google_url = str(resp.headers.get("Location") or "").strip()
    except urllib.error.HTTPError as e:
        google_url = str(e.headers.get("Location") or "").strip()
    except Exception as e:
        print("EASYCOLAB_RC_AUTH_ERR:" + str(e), flush=True)

    if google_url.startswith("https://"):
        print("EASYCOLAB_RC_AUTH_URL:" + google_url, flush=True)
    else:
        print("EASYCOLAB_RC_AUTH_ERR:missing_google_redirect", flush=True)
else:
    raw_log = ""
    if os.path.exists("/tmp/.ec_rc_auth.log"):
        raw_log = " | ".join([ln.strip() for ln in open("/tmp/.ec_rc_auth.log", "r", errors="replace").read().splitlines() if ln.strip()][-3:])[:240]
    print("EASYCOLAB_RC_AUTH_ERR:missing_local_auth_url" + (f" ({raw_log})" if raw_log else ""), flush=True)
"#;

    let Ok(outs_a) = exec_isolated_vm_code(client, session, step_a_code, 90, 3).await else {
        log_fn("⚠️ 未能获取 Google Drive 回环授权链接");
        return String::new();
    };
    let mut google_url = String::new();
    let mut step_a_err = String::new();
    for out in &outs_a {
        for line in out.text.lines() {
            if let Some(u) = line.strip_prefix("EASYCOLAB_RC_AUTH_URL:") {
                google_url = u.trim().to_string();
                break;
            }
            if let Some(e) = line.strip_prefix("EASYCOLAB_RC_AUTH_ERR:") {
                step_a_err = e.trim().to_string();
            }
        }
    }
    if google_url.is_empty() {
        let detail = if step_a_err.is_empty() {
            String::new()
        } else {
            format!(" ({step_a_err})")
        };
        log_fn(&format!("⚠️ 未能获取 Google Drive 回环授权链接{detail}"));
        return String::new();
    }

    let listener = match TcpListener::bind(("127.0.0.1", 53682)).await {
        Ok(l) => l,
        Err(err) => {
            log_fn(&format!("⚠️ 本地授权回调端口 53682 被占用：{err}"));
            return String::new();
        }
    };

    log_fn("📂 首次挂载 Google Drive 需授权一次（授权后永久生效，后续换机自动静默挂载）：已在浏览器打开授权页，请点击「允许」...");
    open_url_in_system_browser(&google_url);

    let mut cb_path = String::new();
    let deadline = Instant::now() + Duration::from_secs(180);
    while Instant::now() < deadline && cb_path.is_empty() {
        let rem = deadline.saturating_duration_since(Instant::now());
        if let Ok(Ok((mut sock, _))) =
            tokio::time::timeout(rem.min(Duration::from_secs(2)), listener.accept()).await
        {
            let mut buf = [0u8; 4096];
            if let Ok(n) = sock.read(&mut buf).await {
                let req_str = String::from_utf8_lossy(&buf[..n]);
                if let Some(first_line) = req_str.lines().next() {
                    if let Some(path) = first_line.split_whitespace().nth(1) {
                        if path.contains("code=") || path.contains("error=") {
                            cb_path = path.to_string();
                            let body_msg = if path.contains("code=") {
                                "<h2>✅ Google Drive 云盘授权成功！</h2><p>EasyColab 正在自动挂载云盘并同步模型，现在可以关闭此页面。</p>"
                            } else {
                                "<h2>⚠️ Google Drive 授权已取消</h2><p>可关闭此页面后在客户端重新点击「挂载云盘」。</p>"
                            };
                            let html = format!(
                                "<html><head><meta charset=\"utf-8\"><title>EasyColab</title></head><body style=\"font-family:-apple-system,sans-serif;padding:48px;text-align:center;\">{body_msg}</body></html>"
                            );
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                html.len(),
                                html
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                        } else {
                            let _ = sock
                                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                }
            }
        }
    }
    drop(listener);

    if cb_path.is_empty() {
        log_fn("⚠️ 等待 Google Drive 浏览器授权回调超时（180 秒内未收到回调）");
        return String::new();
    }
    if !cb_path.contains("code=") {
        let preview: String = cb_path.chars().take(120).collect();
        log_fn(&format!(
            "⚠️ Google Drive 授权未完成或已取消（回调参数：{preview}）"
        ));
        return String::new();
    }

    let cb_json = serde_json::to_string(&cb_path).unwrap_or_else(|_| "\"\"".to_string());
    let step_c_code = format!(
        "CALLBACK_PATH = {cb_json}\n{}",
        r#"
import os, subprocess, time, urllib.request, urllib.error, contextlib

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:
    with opener.open("http://127.0.0.1:53682" + CALLBACK_PATH, timeout=20) as resp:
        resp.read()
except urllib.error.HTTPError as e:
    body = ""
    with contextlib.suppress(Exception):
        body = e.read().decode("utf-8", errors="replace").strip()[:200]
    print(f"EASYCOLAB_RC_CB_ERR:HTTP {e.code} {body}", flush=True)
except Exception as e:
    print(f"EASYCOLAB_RC_CB_ERR:{type(e).__name__}: {e}", flush=True)

log_txt = ""
for _ in range(50):
    time.sleep(0.3)
    if os.path.exists("/tmp/.ec_rc_auth.log"):
        txt = open("/tmp/.ec_rc_auth.log", "r", errors="replace").read()
        log_txt = txt
        if "--->" in txt and "<---" in txt:
            break

print("EASYCOLAB_RC_LOG_BEGIN", flush=True)
print(log_txt[-4000:], flush=True)
print("EASYCOLAB_RC_LOG_END", flush=True)
with contextlib.suppress(Exception):
    if os.path.exists("/tmp/.ec_rc_auth.log"):
        os.remove("/tmp/.ec_rc_auth.log")
subprocess.run(["bash", "-lc", "pkill -9 -f 'rclone authorize' || true"], check=False)
"#
    );

    let Ok(outs_c) = exec_isolated_vm_code(client, session, &step_c_code, 60, 3).await else {
        log_fn("⚠️ 云端 rclone 换取 Google Drive 凭据失败");
        return String::new();
    };
    let vm_out: String = outs_c
        .iter()
        .map(|o| o.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let token_json = extract_rclone_authorize_token_json(&vm_out);
    if token_json.is_empty() {
        log_fn("⚠️ 云端 rclone 换取 Google Drive 凭据失败（未输出有效 token）");
        return String::new();
    }

    let conf_text =
        format!("[easycolab_gdrive]\ntype = drive\nscope = drive\ntoken = {token_json}\n");
    let _ = write_private_file(&client.paths.rclone_drive_conf, &conf_text);
    conf_text
}

pub async fn try_mount_google_drive_native(
    client: &ColabClient,
    store: &SessionStore,
    session: &mut SessionState,
    interactive: bool,
    log_fn: &mut dyn FnMut(&str),
) -> (bool, String) {
    if session.url.is_empty() || session.token.is_empty() || session.endpoint.is_empty() {
        return (false, "缺少实例连接参数".to_string());
    }

    let mut diag_warnings: Vec<String> = Vec::new();
    log_fn("📂 正在自动挂载 Google Drive 云盘...");

    let saved_conf = load_or_build_rclone_drive_conf(&client.paths);
    if !saved_conf.is_empty() {
        match mount_rclone_conf_on_vm(client, session, &saved_conf, log_fn).await {
            Ok((true, msg)) => return (true, msg),
            Ok((false, msg)) => {
                if msg.starts_with("⚠️") {
                    diag_warnings.push(msg);
                }
            }
            Err(err) => {
                let m = format!("⚠️ 已保存的云盘凭据挂载失败 ({err})，尝试重新授权...");
                diag_warnings.push(m.clone());
                log_fn(&m);
            }
        }
    }

    let (ok_silent, msg_silent) =
        try_mount_google_drive_dfs_silent(client, store, session, log_fn).await;
    if ok_silent {
        return (true, msg_silent);
    }

    if interactive {
        let conf_text = authorize_rclone_drive_via_loopback(client, session, log_fn).await;
        if !conf_text.is_empty() {
            match mount_rclone_conf_on_vm(client, session, &conf_text, log_fn).await {
                Ok((true, msg_new)) => return (true, msg_new),
                Ok((false, msg_new)) => {
                    if !msg_new.is_empty() && !diag_warnings.contains(&msg_new) {
                        diag_warnings.push(msg_new);
                    }
                }
                Err(auth_err) => {
                    let warn = format!(
                        "⚠️ Google Drive 授权挂载失败 ({auth_err})，本次回退使用实例本地高速磁盘"
                    );
                    log_fn(&warn);
                    return (false, warn);
                }
            }
        }
    }

    let warn_msg = if let Some(last) = diag_warnings.last() {
        let clean = last.trim_start_matches("⚠️").trim();
        format!("⚠️ Google Drive 挂载失败：{clean}（本次回退使用实例本地高速磁盘）")
    } else {
        "⚠️ Google Drive 未完成授权挂载，本次回退使用实例本地高速磁盘".to_string()
    };
    log_fn(&warn_msg);
    (false, warn_msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;

    #[test]
    fn test_extract_rclone_authorize_token_raw_and_b64() {
        let raw_sample = "Paste the following:\n--->\n{\"access_token\":\"ya29.abc\",\"token_type\":\"Bearer\"}\n<---\n";
        let out = extract_rclone_authorize_token_json(raw_sample);
        assert!(out.contains("ya29.abc"));

        let inner = serde_json::json!({
            "token": "{\"access_token\":\"ya29.nested\",\"refresh_token\":\"1//r\"}"
        });
        let b64 = STANDARD.encode(inner.to_string().as_bytes());
        let wrapped = format!("--->\n{b64}\n<---");
        let out2 = extract_rclone_authorize_token_json(&wrapped);
        assert!(out2.contains("ya29.nested"));
    }
}
