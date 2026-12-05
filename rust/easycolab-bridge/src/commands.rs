use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use reqwest::Client;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::{
    build_auth_url, delete_keyring_token, exchange_auth_code, generate_pkce_pair,
    generate_state_token, get_account_email, load_client_config, load_or_build_rclone_drive_conf,
    load_saved_credentials, save_token_file, write_private_file, BridgePaths, SessionState,
    SessionStore,
};
use crate::colab::{
    candidate_shapes_for_accel, gpu_display_label, resolve_gpu_accel, session_from_assignment,
    web_safe_notebook_hash, ColabApiError, ColabClient,
};
use crate::drive::{exec_isolated_vm_code, try_mount_google_drive_native};
use crate::jupyter::{
    drain_ws_frames, execute_code_on_kernel, open_colab_proxy_ws, send_proxy_ws_heartbeat, WsStream,
};

fn build_http_client() -> Result<Client> {
    Ok(Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .build()?)
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn print_json(v: &Value) {
    println!(
        "{}",
        serde_json::to_string(v).unwrap_or_else(|_| "{}".to_string())
    );
    let _ = io::stdout().flush();
}

pub async fn cmd_auth_status() {
    let paths = BridgePaths::resolve();
    let Ok(http) = build_http_client() else {
        print_json(
            &json!({"ok": false, "logged_in": false, "error": "Failed to build HTTP client"}),
        );
        return;
    };
    if load_saved_credentials(&http, &paths).await.is_none() {
        print_json(&json!({"ok": true, "logged_in": false}));
        return;
    }

    let store = SessionStore::new(paths.sessions_json.clone());
    let colab = ColabClient::new(http.clone(), paths.clone());
    match colab.get_consumption_user_info().await {
        Ok(info) => {
            let (local_sessions, assignments) = colab.sync_sessions(&store).await;
            let name_by_ep: HashMap<&str, &str> = local_sessions
                .values()
                .map(|s| (s.endpoint.as_str(), s.name.as_str()))
                .collect();
            let sess_list: Vec<Value> = assignments
                .iter()
                .map(|a| {
                    json!({
                        "name": name_by_ep.get(a.endpoint.as_str()).copied().unwrap_or("colab-vm"),
                        "endpoint": a.endpoint,
                        "accelerator": a.accelerator,
                        "variant": a.variant,
                        "shape": a.machine_shape,
                    })
                })
                .collect();
            let email = get_account_email(&http, &paths).await;
            print_json(&json!({
                "ok": true,
                "logged_in": true,
                "email": email,
                "paid_balance": round2(info.paid_compute_units_balance),
                "burn_rate_hourly": round2(info.consumption_rate_hourly),
                "active_assignments": info.assignments_count,
                "sessions": sess_list,
            }));
        }
        Err(err) => {
            let email = get_account_email(&http, &paths).await;
            print_json(&json!({
                "ok": false,
                "logged_in": true,
                "email": email,
                "error": err.to_string(),
            }));
        }
    }
}

pub async fn cmd_auth_url() {
    let paths = BridgePaths::resolve();
    let cfg = load_client_config(&paths);
    let (verifier, challenge) = generate_pkce_pair();
    let state = generate_state_token();
    match build_auth_url(&cfg, &challenge, &state) {
        Ok(url) => {
            let _ = write_private_file(&paths.pkce_verifier, &verifier);
            print_json(&json!({"ok": true, "auth_url": url}));
        }
        Err(err) => {
            print_json(&json!({"ok": false, "error": err.to_string()}));
        }
    }
}

pub async fn cmd_auth_code(code: String) {
    let paths = BridgePaths::resolve();
    let Ok(http) = build_http_client() else {
        print_json(
            &json!({"ok": false, "logged_in": false, "error": "Failed to build HTTP client"}),
        );
        return;
    };

    let prev_email = fs::read_to_string(&paths.account_profile_cache)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.get("email").and_then(|e| e.as_str()).map(str::to_string))
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    let cfg = load_client_config(&paths);
    let verifier = fs::read_to_string(&paths.pkce_verifier).ok();
    match exchange_auth_code(&http, &cfg, &code, verifier.as_deref()).await {
        Ok(creds) => {
            let store = SessionStore::new(paths.sessions_json.clone());
            store.clear();
            delete_keyring_token();
            let _ = fs::remove_file(&paths.account_profile_cache);
            let _ = fs::remove_file(&paths.pkce_verifier);

            if let Err(err) = save_token_file(&creds, &paths.token_config) {
                print_json(&json!({"ok": false, "logged_in": false, "error": err.to_string()}));
                return;
            }
            let new_email = get_account_email(&http, &paths)
                .await
                .trim()
                .to_ascii_lowercase();
            if !prev_email.is_empty()
                && !new_email.is_empty()
                && prev_email != new_email
                && paths.rclone_drive_conf.exists()
            {
                let _ = fs::remove_file(&paths.rclone_drive_conf);
            }
            cmd_auth_status().await;
        }
        Err(err) => {
            print_json(&json!({"ok": false, "logged_in": false, "error": err.to_string()}));
        }
    }
}

pub async fn cmd_auth_logout() {
    let paths = BridgePaths::resolve();
    let store = SessionStore::new(paths.sessions_json.clone());
    store.clear();
    delete_keyring_token();
    for p in [
        &paths.token_config,
        &paths.pkce_verifier,
        &paths.account_profile_cache,
        &paths.rclone_drive_conf,
    ] {
        if p.exists() {
            let _ = fs::remove_file(p);
        }
    }
    print_json(&json!({"ok": true, "logged_in": false, "email": ""}));
}

pub async fn cmd_stop_all() {
    let paths = BridgePaths::resolve();
    let Ok(http) = build_http_client() else {
        print_json(&json!({"ok": false, "error": "Failed to build HTTP client"}));
        return;
    };
    if load_saved_credentials(&http, &paths).await.is_none() {
        print_json(&json!({"ok": false, "error": "尚未登录 Google Colab CLI"}));
        return;
    }

    let store = SessionStore::new(paths.sessions_json.clone());
    let colab = ColabClient::new(http, paths);
    let (local_sessions, assignments) = colab.sync_and_adopt_sessions(&store).await;
    let mut endpoints_to_release: Vec<String> = Vec::new();

    let flush_code = "\
import os, subprocess, urllib.request\n\
for _p in (27860, 7860):\n\
    try:\n\
        urllib.request.urlopen(urllib.request.Request(\
f'http://127.0.0.1:{_p}/minimax_api/comfyui/sync_drive', \
data=b'{}', headers={'Content-Type':'application/json'}, method='POST'), timeout=18)\n\
        break\n\
    except Exception:\n\
        pass\n\
try:\n\
    os.sync()\n\
except Exception:\n\
    pass\n\
try:\n\
    if os.path.isdir('/content/drive/MyDrive'):\n\
        try:\n\
            from google.colab import drive\n\
            drive.flush_and_unmount()\n\
        except Exception:\n\
            pass\n\
        subprocess.run(['bash', '-lc', 'fusermount3 -uz /content/drive/MyDrive || fusermount -uz /content/drive/MyDrive || umount /content/drive/MyDrive'], check=False)\n\
except Exception:\n\
    pass\n";

    for s in local_sessions.values() {
        if let Some(kid) = s.kernel_id.as_deref().filter(|k| !k.is_empty()) {
            let _ =
                execute_code_on_kernel(Some(&colab), s, kid, flush_code, false, false, 30).await;
            colab.delete_kernel(s, kid).await;
        }
        if !s.endpoint.is_empty() {
            endpoints_to_release.push(s.endpoint.clone());
        }
        store.remove(&s.name);
    }

    for a in &assignments {
        if !a.endpoint.is_empty() {
            endpoints_to_release.push(a.endpoint.clone());
        }
    }

    let stopped_count = colab
        .unassign_endpoints_and_wait_quota_release(&endpoints_to_release, 8.0)
        .await;

    match colab.get_consumption_user_info().await {
        Ok(info) => {
            let msg = format!(
                "🛑 已彻底释放全部云端实例！当前计费速率: {:.2} CU/小时",
                info.consumption_rate_hourly
            );
            print_json(&json!({
                "ok": true,
                "stopped_count": stopped_count,
                "paid_balance": round2(info.paid_compute_units_balance),
                "burn_rate_hourly": round2(info.consumption_rate_hourly),
                "active_assignments": info.assignments_count,
                "message": msg,
            }));
        }
        Err(err) => {
            print_json(&json!({"ok": false, "error": err.to_string()}));
        }
    }
}

async fn try_adopt_matching_cloud_assignment(
    colab: &ColabClient,
    store: &SessionStore,
    accel: &str,
    session_name: &str,
) -> Option<SessionState> {
    let assignments = colab.list_assignments().await.ok()?;
    for a in assignments {
        if a.accelerator.eq_ignore_ascii_case(accel) {
            let s = session_from_assignment(&a, session_name, None);
            store.add(s.clone());
            return Some(s);
        }
    }
    None
}

async fn allocate_fresh_session(
    colab: &ColabClient,
    store: &SessionStore,
    session_name: &str,
    gpu_type: &str,
) -> Result<SessionState> {
    let accel = resolve_gpu_accel(gpu_type);
    let gpu_desc = gpu_display_label(accel);
    let shape_candidates = candidate_shapes_for_accel(accel);
    let mut rejected_400: Vec<Option<&'static str>> = Vec::new();
    let mut nbh_by_shape: HashMap<Option<&'static str>, String> = HashMap::new();
    for sh in &shape_candidates {
        nbh_by_shape.insert(*sh, web_safe_notebook_hash(Uuid::new_v4()));
    }

    println!("WAKE_LOG: 🚀 正在向 Google Colab 申请分配 {gpu_desc} 实例...");
    let _ = io::stdout().flush();

    let max_attempts = 3usize;
    let retry_delays = [6u64, 10u64];
    let mut attempt = 0usize;
    let mut shape_idx = 0usize;
    let mut cleaned_412_orphans = false;
    let mut last_err_tag = "HTTP 503".to_string();
    let mut assign_res = None;
    let mut chosen_shape = shape_candidates[0];

    while attempt < max_attempts {
        let valid_shapes: Vec<Option<&'static str>> = shape_candidates
            .iter()
            .copied()
            .filter(|sh| !rejected_400.contains(sh))
            .collect();
        let pool = if valid_shapes.is_empty() {
            vec![None]
        } else {
            valid_shapes
        };
        chosen_shape = pool[shape_idx % pool.len()];
        let nbh = nbh_by_shape
            .entry(chosen_shape)
            .or_insert_with(|| web_safe_notebook_hash(Uuid::new_v4()))
            .clone();

        match colab.assign(&nbh, accel, chosen_shape).await {
            Ok(res) => {
                assign_res = Some(res);
                break;
            }
            Err(ColabApiError::TooManyAssignments(_)) => {
                if let Some(adopted) =
                    try_adopt_matching_cloud_assignment(colab, store, accel, session_name).await
                {
                    println!("WAKE_LOG: ✅ 检测到云端已在后台完成 {accel} 实例分配，直接接管！");
                    let _ = io::stdout().flush();
                    return Ok(adopted);
                }
                if !cleaned_412_orphans {
                    cleaned_412_orphans = true;
                    let lingering: Vec<String> = colab
                        .list_assignments()
                        .await
                        .unwrap_or_default()
                        .into_iter()
                        .map(|a| a.endpoint)
                        .filter(|ep| !ep.is_empty())
                        .collect();
                    if !lingering.is_empty() {
                        println!("WAKE_LOG: 🧹 检测到账号下残留未释放实例占用并发名额，正在自动清理后重试...");
                        let _ = io::stdout().flush();
                        colab
                            .unassign_endpoints_and_wait_quota_release(&lingering, 8.0)
                            .await;
                        continue;
                    }
                }
                return Err(anyhow!(
                    "Google Colab 拒绝分配 {gpu_desc} (HTTP 412)：当前账号并发实例数已达上限，或该时段高配机型触发临时配额限制。请确认未在其他浏览器标签页占用实例，稍后重试或临时切换为 A100 / L4。"
                ));
            }
            Err(err) => {
                if let Some(adopted) =
                    try_adopt_matching_cloud_assignment(colab, store, accel, session_name).await
                {
                    println!("WAKE_LOG: ✅ 检测到云端已在后台完成 {accel} 实例分配，直接接管！");
                    let _ = io::stdout().flush();
                    return Ok(adopted);
                }

                if let ColabApiError::HttpStatus { status: 400, .. } = &err {
                    if chosen_shape.is_some() && !rejected_400.contains(&None) {
                        rejected_400.push(chosen_shape);
                        shape_idx = 0;
                        continue;
                    }
                    return Err(anyhow!(
                        "Google Colab 后端拒绝分配 {gpu_desc} (HTTP 400)：当前账号订阅等级可能暂不支持该机型或可用计算单元不足，建议切换为 A100 / L4 / T4 实例。"
                    ));
                }

                if !err.is_retryable() {
                    return Err(anyhow!("{err}"));
                }

                last_err_tag = err.tag();
                attempt += 1;
                shape_idx += 1;
                if attempt >= max_attempts {
                    break;
                }
                let delay = retry_delays[(attempt - 1).min(retry_delays.len() - 1)];
                println!(
                    "WAKE_LOG: ⏳ Google Colab 当前区域 {gpu_desc} 算力池繁忙 ({last_err_tag})，{delay} 秒后进行第 {}/{max_attempts} 次申请...",
                    attempt + 1
                );
                let _ = io::stdout().flush();
                tokio::time::sleep(Duration::from_secs(delay)).await;

                if let Some(adopted_after) =
                    try_adopt_matching_cloud_assignment(colab, store, accel, session_name).await
                {
                    println!("WAKE_LOG: ✅ 检测到云端已完成 {accel} 实例分配，直接接管！");
                    let _ = io::stdout().flush();
                    return Ok(adopted_after);
                }
            }
        }
    }

    let Some(res) = assign_res else {
        return Err(anyhow!(
            "Google Colab 云端当前时段 {gpu_desc} 算力池库存不足 ({last_err_tag})，连续 {max_attempts} 次申请均未分到机器（属于 Colab 官方高配机型时段性缺货，非本地客户端故障）。建议稍等几分钟再试，或在左侧临时切换为 A100 / L4 实例。"
        ));
    };

    let s = SessionState {
        name: session_name.to_string(),
        token: res.runtime_proxy_info.token,
        url: res.runtime_proxy_info.url,
        endpoint: res.endpoint,
        token_expires_at: res.runtime_proxy_info.token_expires_at,
        kernel_id: None,
        session_id: Some(Uuid::new_v4().simple().to_string()),
        variant: Some("GPU".to_string()),
        accelerator: Some(accel.to_string()),
        machine_shape: Some(if chosen_shape == Some("hm") {
            "HIGH_RAM".to_string()
        } else {
            "STANDARD".to_string()
        }),
    };
    store.add(s.clone());
    println!("WAKE_LOG: ✅ 成功分配 {accel} 云端虚拟机！正在等待容器内核就绪...");
    let _ = io::stdout().flush();
    Ok(s)
}

const BOOT_CODE_BODY: &str = r#"
import os, sys, time, re, shutil, subprocess

try:
    with open(ADMIN_STAGE, encoding="ascii") as stream:
        admin_password = stream.read()
finally:
    if os.path.exists(ADMIN_STAGE):
        os.unlink(ADMIN_STAGE)

if not shutil.which("nginx"):
    subprocess.run(["apt-get", "update", "-qq"], check=True)
    subprocess.run(["apt-get", "install", "-y", "-qq", "nginx-light"], check=True)
    # apt may start the distribution's default site.
    subprocess.run(["service", "nginx", "stop"], check=False)

# 0. 清理旧实例可能残留的公共 ADC 失效 rclone 配置；若未通过原生 DriveFS 挂载且用户配置了自有 OAuth rclone，则启用备用挂载
rc_existing = os.path.expanduser("~/.config/rclone/rclone.conf")
rc_stage = "/content/.easycolab_rclone.conf"
if os.path.exists(rc_stage):
    rc_dir = os.path.expanduser("~/.config/rclone")
    os.makedirs(rc_dir, mode=0o700, exist_ok=True)
    shutil.move(rc_stage, rc_existing)
    os.chmod(rc_existing, 0o600)
elif os.path.exists(rc_existing):
    try:
        rc_txt = open(rc_existing, "r", encoding="utf-8", errors="ignore").read()
        if "client_id = 764086051850-" in rc_txt:
            os.remove(rc_existing)
    except Exception:
        pass

def _drive_mount_healthy():
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as mf:
            has_entry = any(
                len(ln.split()) >= 2 and ln.split()[1] in ("/content/drive/MyDrive", "/content/drive")
                for ln in mf
            )
        if not has_entry:
            return False
        return (
            subprocess.run(
                ["timeout", "3", "stat", "/content/drive/MyDrive"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            ).returncode
            == 0
        )
    except Exception:
        return False

_native_drive_ok = _drive_mount_healthy()
if not _native_drive_ok and os.path.exists(rc_existing):
    if not shutil.which("rclone"):
        subprocess.run(
            ["bash", "-lc", "curl -fsSL https://downloads.rclone.org/rclone-current-linux-amd64.zip -o /tmp/rclone.zip && unzip -q -o /tmp/rclone.zip -d /tmp && cp /tmp/rclone-*-linux-amd64/rclone /usr/local/bin/rclone && chmod +x /usr/local/bin/rclone && rm -rf /tmp/rclone*"],
            check=False,
        )
    if not shutil.which("fusermount3"):
        subprocess.run(["apt-get", "update", "-qq"], check=False)
        subprocess.run(["apt-get", "install", "-y", "-qq", "fuse3"], check=False)
        if not shutil.which("fusermount3") and shutil.which("fusermount"):
            try:
                os.symlink(shutil.which("fusermount"), "/usr/local/bin/fusermount3")
            except Exception:
                pass
    if shutil.which("rclone") and not _drive_mount_healthy():
        subprocess.run(
            ["bash", "-lc", "fusermount3 -uz /content/drive/MyDrive || fusermount -uz /content/drive/MyDrive || umount -l /content/drive/MyDrive || true"],
            check=False,
        )
        subprocess.run(["pkill", "-9", "-f", "rclone mount easycolab_gdrive:"], check=False)
        if os.path.exists("/dev/fuse") and shutil.which("fusermount3"):
            os.makedirs("/content/drive/MyDrive", exist_ok=True)
            _mount_cmd = [
                "rclone", "mount", "easycolab_gdrive:", "/content/drive/MyDrive",
                "--config", rc_existing,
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
            subprocess.Popen(
                _mount_cmd,
                start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            for _ in range(60):
                if _drive_mount_healthy():
                    print("✅ 已通过自定义 OAuth 自动挂载 Google Drive (/content/drive/MyDrive)！", flush=True)
                    break
                time.sleep(0.5)

# 1. 如果尚未安装 DiffSynth-Studio，自动快速安装 (含最新 transformers 以支持 Qwen3.8-27B)
if not os.path.exists("/content/DiffSynth-Studio"):
    print("正在克隆 DiffSynth-Studio...", flush=True)
    subprocess.run(["git", "clone", "--depth", "1", "https://github.com/modelscope/DiffSynth-Studio.git", "/content/DiffSynth-Studio"], check=True)
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", "-U", "transformers", "accelerate", "bitsandbytes", "huggingface_hub", "hf_transfer", "qwen-vl-utils", "einops", "kernels>=0.17.2,<0.18.0", "av", "gradio", "modelscope", "imageio", "imageio-ffmpeg", "scipy", "soundfile", "librosa"], check=True)
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--no-deps", "fla-core", "flash-linear-attention"], check=False)
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--no-deps", "--only-binary=:all:", "causal-conv1d"], check=False)
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", "-e", "/content/DiffSynth-Studio"], check=True)
else:
    try:
        from fla.ops.gated_delta_rule import chunk_gated_delta_rule  # noqa: F401
        import kernels  # noqa: F401
    except Exception:
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", "einops", "kernels>=0.17.2,<0.18.0"], check=False)
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--no-deps", "--force-reinstall", "fla-core", "flash-linear-attention"], check=False)

# 2. 检查是否已有运行中的 app.py 或 llama-server，先清理旧进程释放 GPU 显存
subprocess.run(["pkill", "-f", "python.*/content/app.py"], check=False)
subprocess.run(["pkill", "-f", "llama-server"], check=False)
time.sleep(1)
subprocess.run(["pkill", "-9", "-f", "python.*/content/app.py"], check=False)
subprocess.run(["pkill", "-f", "nginx.*easycolab-auth-"], check=False)
subprocess.run(["pkill", "-f", "frpc_linux_amd64"], check=False)

# 3. 后台启动 /content/app.py 并等待 gradio.live 链接生成
log_path = "/content/easycolab_server.log"
if os.path.exists(log_path):
    os.remove(log_path)

with open(log_path, "w") as out_f:
    child_env = {**os.environ, "EASYCOLAB_ADMIN_PASSWORD": admin_password}
    if INITIAL_IDLE_MINUTES is not None:
        child_env["EASYCOLAB_IDLE_TIMEOUT_MINUTES"] = str(INITIAL_IDLE_MINUTES)
    subprocess.Popen([sys.executable, "-u", "/content/app.py"], cwd="/content", env=child_env, stdout=out_f, stderr=subprocess.STDOUT, start_new_session=True)

url_re = re.compile(r"^EasyColab URL: (https://[a-zA-Z0-9-]+\.gradio\.live)$", re.MULTILINE)
found_url = None
for _ in range(90):
    time.sleep(2)
    if os.path.exists(log_path):
        txt = open(log_path, "r", errors="replace").read()
        m = url_re.search(txt)
        if m:
            found_url = m.group(1)
            break

if found_url:
    print("WAKE_URL:" + found_url, flush=True)
else:
    tail = open(log_path, "r", errors="replace").read()[-600:] if os.path.exists(log_path) else "no log"
    print("WAKE_ERROR: 启动超时，日志尾部: " + tail, flush=True)
"#;

pub async fn cmd_wake(gpu_type: String, app_py_path: Option<String>) {
    let paths = BridgePaths::resolve();
    let Ok(http) = build_http_client() else {
        println!("WAKE_ERROR: Failed to build HTTP client");
        return;
    };
    if load_saved_credentials(&http, &paths).await.is_none() {
        println!("WAKE_ERROR: 尚未授权登录 Google 账号，请先点击「🔑 绑定账号」");
        let _ = io::stdout().flush();
        return;
    }

    let password = std::env::var("EASYCOLAB_ADMIN_PASSWORD").unwrap_or_default();
    if password.is_empty() {
        println!("WAKE_ERROR: Set a management password before deploying");
        let _ = io::stdout().flush();
        return;
    }
    let valid_pw = (24..=256).contains(&password.len())
        && password
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !valid_pw {
        println!("WAKE_ERROR: Management password must contain 24-256 URL-safe ASCII characters (A-Z, a-z, 0-9, _, -)");
        let _ = io::stdout().flush();
        return;
    }
    let initial_idle_minutes: Option<i64> = std::env::var("EASYCOLAB_IDLE_TIMEOUT_MINUTES")
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok());

    let resolved_app_py = app_py_path
        .filter(|p| !p.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join("app.py")
        });

    let store = SessionStore::new(paths.sessions_json.clone());
    let colab = ColabClient::new(http, paths);

    let run_result: Result<()> = async {
        let mut session_name = "easycolab".to_string();
        let requested_accel = resolve_gpu_accel(&gpu_type);
        println!("WAKE_LOG: 🔍 正在检查账号下已有的 Colab 实例...");
        let _ = io::stdout().flush();

        let (local_sessions, assignments) = colab.sync_sessions(&store).await;
        let ep_to_local: HashMap<&str, &SessionState> = local_sessions
            .values()
            .filter(|s| !s.endpoint.is_empty())
            .map(|s| (s.endpoint.as_str(), s))
            .collect();

        let preferred_local = local_sessions
            .get("easycolab")
            .or_else(|| local_sessions.get("aevix"))
            .or_else(|| local_sessions.get("minimax"))
            .or_else(|| local_sessions.values().next());
        if let Some(pref) = preferred_local {
            if !pref.name.is_empty() {
                session_name = pref.name.clone();
            }
        }

        let mut target_session: Option<SessionState> = None;
        let matching_assignments: Vec<_> = assignments
            .iter()
            .filter(|a| a.accelerator.eq_ignore_ascii_case(requested_accel))
            .collect();
        let other_assignments: Vec<_> = assignments
            .iter()
            .filter(|a| !a.accelerator.eq_ignore_ascii_case(requested_accel))
            .collect();
        let mut dead_matching_eps: Vec<String> = Vec::new();

        for a in &matching_assignments {
            let existing_local = ep_to_local.get(a.endpoint.as_str()).copied();
            let candidate = session_from_assignment(a, &session_name, existing_local);
            println!(
                "WAKE_LOG: ♻️ 正在检查已有实例 [{}] ({}) 连通性...",
                candidate.name, a.accelerator
            );
            let _ = io::stdout().flush();
            if colab.wait_for_runtime_ready(&candidate, 18).await {
                store.add(candidate.clone());
                target_session = Some(candidate);
                break;
            } else {
                let prefix: String = a.endpoint.chars().take(18).collect();
                println!("WAKE_LOG: ⚠️ 旧实例 ({prefix}...) 已失效或正在销毁，准备清理...");
                let _ = io::stdout().flush();
                dead_matching_eps.push(a.endpoint.clone());
            }
        }

        let mut target_session = if let Some(found) = target_session {
            let mut extra_eps = dead_matching_eps;
            for a in &matching_assignments {
                if a.endpoint != found.endpoint {
                    extra_eps.push(a.endpoint.clone());
                }
            }
            for s in local_sessions.values() {
                if !s.endpoint.is_empty() && s.endpoint != found.endpoint {
                    extra_eps.push(s.endpoint.clone());
                }
                if s.name != found.name {
                    store.remove(&s.name);
                }
            }
            if !extra_eps.is_empty() {
                colab
                    .unassign_endpoints_and_wait_quota_release(&extra_eps, 5.0)
                    .await;
            }
            found
        } else {
            let mut release_eps = dead_matching_eps.clone();
            for a in &other_assignments {
                if !a.endpoint.is_empty() {
                    release_eps.push(a.endpoint.clone());
                }
            }
            for s in local_sessions.values() {
                if !s.endpoint.is_empty() {
                    release_eps.push(s.endpoint.clone());
                }
                store.remove(&s.name);
            }
            if !release_eps.is_empty() {
                let mut labels: BTreeSet<String> = other_assignments
                    .iter()
                    .map(|a| a.accelerator.clone())
                    .collect();
                if !dead_matching_eps.is_empty() {
                    labels.insert(requested_accel.to_string());
                }
                let label_str = if labels.is_empty() {
                    "旧实例".to_string()
                } else {
                    labels.into_iter().collect::<Vec<_>>().join(" / ")
                };
                println!(
                    "WAKE_LOG: 🔄 当前已占用实例 [{label_str}]，正在彻底释放并等待配额就绪以切换为 [{requested_accel}]..."
                );
                let _ = io::stdout().flush();
                colab
                    .unassign_endpoints_and_wait_quota_release(&release_eps, 8.0)
                    .await;
            }

            let fresh = allocate_fresh_session(&colab, &store, &session_name, &gpu_type).await?;
            if !colab.wait_for_runtime_ready(&fresh, 50).await {
                println!("WAKE_LOG: ⏳ 容器仍在初始化，继续尝试连接内核...");
                let _ = io::stdout().flush();
            }
            fresh
        };

        println!("WAKE_LOG: 正在上传最新多模型开源服务端代码 (app.py)...");
        let _ = io::stdout().flush();
        let app_bytes = fs::read(&resolved_app_py)?;
        for attempt in 0..4 {
            match colab.upload_file(&target_session, &app_bytes, "content/app.py").await {
                Ok(()) => break,
                Err(e) => {
                    if attempt == 3 {
                        return Err(e);
                    }
                    tokio::time::sleep(Duration::from_millis(2500)).await;
                }
            }
        }

        let runtime_auth_path = resolved_app_py
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("runtime_auth.py");
        let auth_bytes = fs::read(&runtime_auth_path)?;
        colab
            .upload_file(&target_session, &auth_bytes, "content/runtime_auth.py")
            .await?;

        let (drive_ok, _) = try_mount_google_drive_native(
            &colab,
            &store,
            &mut target_session,
            true,
            &mut |m| {
                println!("WAKE_LOG: {m}");
                let _ = io::stdout().flush();
            },
        )
        .await;

        if !drive_ok {
            let rclone_conf = load_or_build_rclone_drive_conf(&colab.paths);
            if !rclone_conf.is_empty() {
                let _ = colab
                    .upload_file(
                        &target_session,
                        rclone_conf.as_bytes(),
                        "content/.easycolab_rclone.conf",
                    )
                    .await;
            }
        }

        println!("WAKE_LOG: 正在云端配置 Google Drive 持久化、多模型引擎并启动隧道 (约需 40~90 秒)...");
        let _ = io::stdout().flush();

        let mut s_run = target_session.clone();
        let outputs = match run_boot_on_runtime(
            &colab,
            &store,
            &mut s_run,
            &password,
            initial_idle_minutes,
            true,
        )
        .await
        {
            Ok(o) => o,
            Err(_) => {
                run_boot_on_runtime(
                    &colab,
                    &store,
                    &mut s_run,
                    &password,
                    initial_idle_minutes,
                    false,
                )
                .await?
            }
        };

        for out in outputs {
            if !out.text.is_empty() {
                for line in out.text.lines() {
                    println!("{line}");
                    let _ = io::stdout().flush();
                }
            } else if out.output_type == "error" {
                println!("WAKE_ERROR: {}", out.evalue);
                let _ = io::stdout().flush();
            }
        }
        Ok(())
    }
    .await;

    if let Err(err) = run_result {
        println!("WAKE_ERROR: {err}");
        let _ = io::stdout().flush();
    }
}

async fn run_boot_on_runtime(
    colab: &ColabClient,
    store: &SessionStore,
    sess: &mut SessionState,
    password: &str,
    initial_idle_minutes: Option<i64>,
    use_saved_kernel: bool,
) -> Result<Vec<crate::jupyter::KernelOutputItem>> {
    let kid = if use_saved_kernel {
        if let Some(k) = sess.kernel_id.clone().filter(|s| !s.is_empty()) {
            k
        } else {
            let k = colab.start_fresh_kernel(sess, 25.0).await?;
            sess.kernel_id = Some(k.clone());
            store.add(sess.clone());
            k
        }
    } else {
        sess.kernel_id = None;
        sess.session_id = None;
        let k = colab.start_fresh_kernel(sess, 25.0).await?;
        sess.kernel_id = Some(k.clone());
        sess.session_id = Some(Uuid::new_v4().simple().to_string());
        store.add(sess.clone());
        k
    };

    let stage = format!(".easycolab-management-{}", Uuid::new_v4().simple());
    colab
        .upload_file(sess, password.as_bytes(), &format!("content/{stage}"))
        .await?;

    let idle_repr = match initial_idle_minutes {
        Some(m) => m.to_string(),
        None => "None".to_string(),
    };
    let stage_json = serde_json::to_string(&format!("/content/{stage}"))?;
    let code =
        format!("ADMIN_STAGE = {stage_json}\nINITIAL_IDLE_MINUTES = {idle_repr}\n{BOOT_CODE_BODY}");
    execute_code_on_kernel(Some(colab), sess, &kid, &code, false, false, 300).await
}

pub async fn cmd_keepalive() {
    let paths = BridgePaths::resolve();
    let Ok(http) = build_http_client() else {
        print_json(
            &json!({"ok": false, "logged_in": true, "error": "Failed to build HTTP client"}),
        );
        return;
    };
    if load_saved_credentials(&http, &paths).await.is_none() {
        print_json(&json!({"ok": true, "logged_in": false}));
        return;
    }

    let store = SessionStore::new(paths.sessions_json.clone());
    let colab = ColabClient::new(http, paths);
    let (mut local_sessions, _) = colab.sync_and_adopt_sessions(&store).await;
    let mut touched = 0usize;
    let mut warnings: Vec<String> = Vec::new();

    for s in local_sessions.values_mut() {
        colab.touch_tunnel_keepalive(&s.endpoint).await;
        if s.url.is_empty() || s.token.is_empty() {
            continue;
        }
        match colab.resolve_or_start_remote_kernel(s, &store, 12.0).await {
            Ok(kid) => match open_colab_proxy_ws(s, &kid, 15.0).await {
                Ok(mut ws) => {
                    let sid = s
                        .session_id
                        .clone()
                        .unwrap_or_else(|| Uuid::new_v4().simple().to_string());
                    if send_proxy_ws_heartbeat(&mut ws, &sid, false).await {
                        touched += 1;
                    } else {
                        warnings.push(format!("{}: heartbeat closed", s.name));
                    }
                    ws.close().await;
                }
                Err(e) => warnings.push(format!("{}: {e}", s.name)),
            },
            Err(e) => warnings.push(format!("{}: {e}", s.name)),
        }
    }

    match colab.get_consumption_user_info().await {
        Ok(info) => {
            let mut payload = json!({
                "ok": true,
                "logged_in": true,
                "touched_kernels": touched,
                "paid_balance": round2(info.paid_compute_units_balance),
                "burn_rate_hourly": round2(info.consumption_rate_hourly),
                "active_assignments": info.assignments_count,
            });
            if !warnings.is_empty() {
                if let Some(obj) = payload.as_object_mut() {
                    obj.insert("warning".into(), Value::String(warnings.join("; ")));
                }
            }
            print_json(&payload);
        }
        Err(err) => {
            print_json(&json!({"ok": false, "logged_in": true, "error": err.to_string()}));
        }
    }
}

fn emit_keepalive(obj: &Value, stop: &AtomicBool) {
    let line = format!(
        "KEEPALIVE_JSON:{}",
        serde_json::to_string(obj).unwrap_or_else(|_| "{}".to_string())
    );
    if writeln!(io::stdout(), "{line}").is_err() || io::stdout().flush().is_err() {
        stop.store(true, Ordering::SeqCst);
    }
}

pub async fn cmd_keepalive_daemon() {
    let stop = Arc::new(AtomicBool::new(false));

    #[cfg(unix)]
    let initial_ppid = std::os::unix::process::parent_id();

    // Signal watcher (SIGINT / SIGTERM)
    {
        let stop_sig = stop.clone();
        tokio::spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{signal, SignalKind};
                let mut sigterm = signal(SignalKind::terminate()).ok();
                let mut sigint = signal(SignalKind::interrupt()).ok();
                tokio::select! {
                    _ = async {
                        if let Some(ref mut s) = sigterm {
                            let _ = s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {}
                    _ = async {
                        if let Some(ref mut s) = sigint {
                            let _ = s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {}
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
            stop_sig.store(true, Ordering::SeqCst);
        });
    }

    // Parent stdin EOF watcher when not attached to a TTY
    if !io::stdin().is_terminal() {
        let stop_stdin = stop.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let stdin = io::stdin();
            let mut lock = stdin.lock();
            loop {
                if stop_stdin.load(Ordering::SeqCst) {
                    break;
                }
                match lock.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        stop_stdin.store(true, Ordering::SeqCst);
                        break;
                    }
                    Ok(_) => {}
                }
            }
        });
    }

    let paths = BridgePaths::resolve();
    let Ok(http) = build_http_client() else {
        emit_keepalive(
            &json!({"ok": false, "logged_in": false, "ws_connected": false}),
            &stop,
        );
        return;
    };
    if load_saved_credentials(&http, &paths).await.is_none() {
        emit_keepalive(
            &json!({"ok": true, "logged_in": false, "ws_connected": false}),
            &stop,
        );
        return;
    }

    let store = SessionStore::new(paths.sessions_json.clone());
    let http_chk = http.clone();
    let paths_chk = paths.clone();
    let colab = ColabClient::new(http, paths);
    let mut ws_map: HashMap<String, (WsStream, String, String)> = HashMap::new();
    let mut local_sessions: BTreeMap<String, SessionState> = BTreeMap::new();
    let mut last_sync: Option<Instant> = None;
    let mut last_hb: Option<Instant> = None;
    let mut last_usage: Option<Instant> = None;
    let mut force_resync = true;

    while !stop.load(Ordering::SeqCst) {
        #[cfg(unix)]
        if std::os::unix::process::parent_id() != initial_ppid {
            stop.store(true, Ordering::SeqCst);
            break;
        }

        let min_ttl = local_sessions
            .values()
            .map(SessionState::token_ttl_seconds)
            .fold(3600.0_f64, f64::min);
        let sync_due = force_resync
            || last_sync.is_none_or(|t| t.elapsed() >= Duration::from_secs(480))
            || (min_ttl < 600.0 && last_sync.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)));

        if sync_due {
            let (synced, _) = colab.sync_and_adopt_sessions(&store).await;
            local_sessions = synced;
            last_sync = Some(Instant::now());
            force_resync = false;

            let active_eps: BTreeSet<&str> = local_sessions
                .values()
                .map(|s| s.endpoint.as_str())
                .filter(|ep| !ep.is_empty())
                .collect();
            let stale: Vec<String> = ws_map
                .keys()
                .filter(|k| !active_eps.contains(k.as_str()))
                .cloned()
                .collect();
            for ep in stale {
                if let Some((mut ws, _, _)) = ws_map.remove(&ep) {
                    ws.close().await;
                }
            }
        }

        if local_sessions.is_empty() {
            if last_usage.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
                if let Ok(info) = colab.get_consumption_user_info().await {
                    last_usage = Some(Instant::now());
                    emit_keepalive(
                        &json!({
                            "ok": true,
                            "logged_in": true,
                            "ws_connected": false,
                            "paid_balance": round2(info.paid_compute_units_balance),
                            "burn_rate_hourly": round2(info.consumption_rate_hourly),
                            "active_assignments": info.assignments_count,
                        }),
                        &stop,
                    );
                }
            }
            for _ in 0..30 {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            force_resync = true;
            continue;
        }

        let need_hb = last_hb.is_none_or(|t| t.elapsed() >= Duration::from_secs(25));
        let mut any_ws_ok = false;
        let mut last_warn = String::new();

        let keys: Vec<String> = local_sessions.keys().cloned().collect();
        for key in keys {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let Some(s) = local_sessions.get_mut(&key) else {
                continue;
            };
            let ep = if !s.endpoint.is_empty() {
                s.endpoint.clone()
            } else {
                s.name.clone()
            };

            if let Some((_, old_url, old_tok)) = ws_map.get(&ep) {
                if old_url != &s.url || old_tok != &s.token {
                    if let Some((mut ws, _, _)) = ws_map.remove(&ep) {
                        ws.close().await;
                    }
                }
            }

            if !ws_map.contains_key(&ep) {
                match colab.resolve_or_start_remote_kernel(s, &store, 12.0).await {
                    Ok(kid) => match open_colab_proxy_ws(s, &kid, 15.0).await {
                        Ok(mut new_ws) => {
                            let sid = s
                                .session_id
                                .clone()
                                .unwrap_or_else(|| Uuid::new_v4().simple().to_string());
                            if send_proxy_ws_heartbeat(&mut new_ws, &sid, false).await {
                                ws_map.insert(ep.clone(), (new_ws, s.url.clone(), s.token.clone()));
                                any_ws_ok = true;
                                last_hb = Some(Instant::now());
                            } else {
                                new_ws.close().await;
                                force_resync = true;
                            }
                        }
                        Err(e) => {
                            last_warn = e.to_string();
                            force_resync = true;
                        }
                    },
                    Err(e) => {
                        last_warn = e.to_string();
                        force_resync = true;
                    }
                }
            } else if let Some((cur_ws, _, _)) = ws_map.get_mut(&ep) {
                let sid = s
                    .session_id
                    .clone()
                    .unwrap_or_else(|| Uuid::new_v4().simple().to_string());
                if need_hb {
                    if send_proxy_ws_heartbeat(cur_ws, &sid, false).await {
                        any_ws_ok = true;
                    } else {
                        if let Some((mut ws, _, _)) = ws_map.remove(&ep) {
                            ws.close().await;
                        }
                        force_resync = true;
                        last_warn = "ws heartbeat lost, reconnecting".to_string();
                    }
                } else if drain_ws_frames(cur_ws, 1.0, "").await {
                    any_ws_ok = true;
                } else {
                    if let Some((mut ws, _, _)) = ws_map.remove(&ep) {
                        ws.close().await;
                    }
                    force_resync = true;
                    last_warn = "ws closed by peer, reconnecting".to_string();
                }
            }
        }

        if need_hb && any_ws_ok {
            last_hb = Some(Instant::now());
        }

        if last_usage.is_none_or(|t| t.elapsed() >= Duration::from_secs(45)) {
            for s in local_sessions.values() {
                colab.touch_tunnel_keepalive(&s.endpoint).await;
            }
            match colab.get_consumption_user_info().await {
                Ok(info) => {
                    last_usage = Some(Instant::now());
                    let mut payload = json!({
                        "ok": true,
                        "logged_in": true,
                        "ws_connected": any_ws_ok,
                        "paid_balance": round2(info.paid_compute_units_balance),
                        "burn_rate_hourly": round2(info.consumption_rate_hourly),
                        "active_assignments": info.assignments_count,
                    });
                    if !last_warn.is_empty() {
                        if let Some(obj) = payload.as_object_mut() {
                            obj.insert("warning".into(), Value::String(last_warn));
                        }
                    }
                    emit_keepalive(&payload, &stop);
                }
                Err(err) => {
                    last_usage = Some(Instant::now());
                    let still_logged_in = load_saved_credentials(&http_chk, &paths_chk)
                        .await
                        .is_some();
                    emit_keepalive(
                        &json!({
                            "ok": false,
                            "logged_in": still_logged_in,
                            "ws_connected": any_ws_ok,
                            "warning": err.to_string(),
                        }),
                        &stop,
                    );
                    if !still_logged_in {
                        break;
                    }
                }
            }
        }

        let wait_ms = if !any_ws_ok {
            3000
        } else if need_hb {
            1000
        } else {
            0
        };
        if wait_ms > 0 {
            let steps = wait_ms / 150;
            for _ in 0..steps {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }
    }

    for (_, (mut ws, _, _)) in ws_map.drain() {
        ws.close().await;
    }
}

pub async fn cmd_mount_drive() {
    let paths = BridgePaths::resolve();
    let Ok(http) = build_http_client() else {
        print_json(&json!({"ok": false, "mounted": false, "error": "Failed to build HTTP client"}));
        return;
    };
    if load_saved_credentials(&http, &paths).await.is_none() {
        print_json(
            &json!({"ok": false, "mounted": false, "error": "尚未绑定 Google 账号，请先完成授权登录"}),
        );
        return;
    }

    let store = SessionStore::new(paths.sessions_json.clone());
    let colab = ColabClient::new(http, paths);
    let (mut local_sessions, _) = colab.sync_and_adopt_sessions(&store).await;
    let Some(mut target_session) = local_sessions
        .remove("easycolab")
        .or_else(|| local_sessions.into_values().next())
    else {
        print_json(
            &json!({"ok": false, "mounted": false, "error": "当前账号下未检测到运行中的 Colab 实例"}),
        );
        return;
    };

    let mut diag_logs: Vec<String> = Vec::new();
    let (ok, msg) =
        try_mount_google_drive_native(&colab, &store, &mut target_session, true, &mut |m| {
            diag_logs.push(m.to_string());
            eprintln!("{m}");
        })
        .await;

    if ok {
        let sync_code = r#"
import os, json, shutil, subprocess, sys, urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
synced_via_api = False
for _p in (27860, 7860):
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{_p}/minimax_api/sync_drive_models",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req, timeout=15) as r:
            if r.status == 200:
                synced_via_api = True
                break
    except Exception:
        pass

if not synced_via_api and os.path.isdir("/content/drive/MyDrive"):
    bg_script = '''
import os, shutil, subprocess
drive_root = "/content/drive/MyDrive/EasyColab_Models"
os.makedirs(drive_root, exist_ok=True)
builtin_map = {
    "minimax_h3": "MiniMaxAI/MiniMax-H3",
    "minimax_h3_image": "MiniMaxAI/MiniMax-H3-Image",
    "qwen38_27b": "Qwen/Qwen3.8-27B",
    "qwen38_27b_gguf": "unsloth/Qwen3.8-27B-GGUF",
    "qwen_image_21": "Qwen/Qwen-Image-2.1",
    "z_image_turbo": "Tongyi-MAI/Z-Image-Turbo",
}
tasks = []
local_root = "/content/models"
if os.path.isdir(local_root):
    for owner in os.listdir(local_root):
        if owner.startswith("_"):
            continue
        owner_dir = os.path.join(local_root, owner)
        if not os.path.isdir(owner_dir):
            continue
        for repo in os.listdir(owner_dir):
            src_base = os.path.join(owner_dir, repo)
            if not os.path.isdir(src_base):
                continue
            for root, _, files in os.walk(src_base):
                for fn in files:
                    sp = os.path.join(root, fn)
                    if os.path.islink(sp) or not os.path.isfile(sp) or os.path.getsize(sp) <= 65536:
                        continue
                    rel = os.path.relpath(sp, src_base)
                    dp = os.path.join(drive_root, owner, repo, rel)
                    if not (os.path.exists(dp) and os.path.getsize(dp) == os.path.getsize(sp)):
                        tasks.append((sp, dp))
shm_root = "/dev/shm/EasyColab_Models"
if os.path.isdir(shm_root):
    for mid in os.listdir(shm_root):
        repo_sub = builtin_map.get(mid)
        if not repo_sub:
            continue
        src_base = os.path.join(shm_root, mid)
        for root, _, files in os.walk(src_base):
            for fn in files:
                sp = os.path.join(root, fn)
                if os.path.islink(sp) or not os.path.isfile(sp) or os.path.getsize(sp) <= 65536:
                    continue
                rel = os.path.relpath(sp, src_base)
                dp = os.path.join(drive_root, repo_sub, rel)
                if not (os.path.exists(dp) and os.path.getsize(dp) == os.path.getsize(sp)):
                    tasks.append((sp, dp))
need = sum(os.path.getsize(sp) for sp, _ in tasks)
rc_conf = os.path.expanduser("~/.config/rclone/rclone.conf")
if need > 0 and shutil.disk_usage("/content/drive/MyDrive").free >= need + 2 * (1024 ** 3):
    if os.path.exists(rc_conf) and shutil.which("rclone"):
        for sp, dp in sorted(tasks, key=lambda x: os.path.getsize(x[0])):
            rel_dst = os.path.relpath(dp, "/content/drive/MyDrive")
            subprocess.run([
                "rclone", "copyto", sp, f"easycolab_gdrive:{rel_dst}",
                "--config", rc_conf, "--drive-chunk-size", "128M", "--tpslimit", "2", "--retries", "6",
            ], check=False)
    else:
        for sp, dp in tasks:
            try:
                if shutil.disk_usage("/content").free < os.path.getsize(sp) + 8 * (1024 ** 3):
                    continue
                os.makedirs(os.path.dirname(dp), exist_ok=True)
                tmp = dp + ".syncing"
                with open(sp, "rb") as rf, open(tmp, "wb") as wf:
                    shutil.copyfileobj(rf, wf, length=32 * 1024 * 1024)
                os.replace(tmp, dp)
                with open(dp, "rb") as df:
                    os.fsync(df.fileno())
            except Exception:
                pass
'''
    subprocess.Popen([sys.executable, "-c", bg_script], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
"#;
        let _ = exec_isolated_vm_code(&colab, &target_session, sync_code, 25, 1).await;
    }

    print_json(&json!({
        "ok": ok,
        "mounted": ok,
        "message": msg,
        "logs": diag_logs,
    }));
}
