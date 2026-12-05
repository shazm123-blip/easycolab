#!/usr/bin/env python3
"""
Local Headless Google Colab Bridge for EasyColab macOS App.
Powered by google-colab-cli (inspired by FireTable/comfy-colab-kit).
Supports:
  - auth_status : Check OAuth login state, real CU balance, hourly burn rate, and active VMs
  - auth_url    : Generate Google OAuth2 authorization URL for 1-click browser login
  - auth_code   : Exchange Google authorization code and save ~/.config/colab-cli/token.json
  - wake        : Provision/reuse Colab GPU VM (G4/H100/A100/L4/T4), deploy app.py, and return gradio.live URL
  - keepalive   : Refresh Colab runtime proxy & kernel activity while active
  - stop_all    : Unassign and terminate all active Colab VMs on the account (verify 0 CU/hr burn)
"""
from __future__ import annotations

import os
import re
import sys
import json
import time
import uuid
import base64
import signal
import argparse
import tempfile
import threading
import contextlib
import subprocess
import webbrowser
import http.server
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from importlib import resources

import requests
import websocket
from websocket import ABNF
from google.auth.transport.requests import AuthorizedSession, Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow


def _ensure_utf8_stdio():
    """确保 Windows / macOS 子进程管道输出始终采用 UTF-8 编码，避免 emoji 在 GBK 代码页下抛出 UnicodeEncodeError"""
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


_ensure_utf8_stdio()


def _inject_system_proxies_into_environ():
    """
    从系统配置 (urllib.request.getproxies) 读取代理并注入 HTTP_PROXY / HTTPS_PROXY / NO_PROXY，
    确保独立调用 colab_bridge.py 时 websocket-client 也能走系统代理访问 Colab Runtime Proxy，
    同时确保本机回环地址 (127.0.0.1, localhost) 不走代理。
    """
    try:
        proxies = urllib.request.getproxies()
        if not (os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")):
            https_proxy = proxies.get("https") or proxies.get("http")
            if https_proxy:
                os.environ["HTTPS_PROXY"] = https_proxy
                os.environ["https_proxy"] = https_proxy
        if not (os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy")):
            http_proxy = proxies.get("http")
            if http_proxy:
                os.environ["HTTP_PROXY"] = http_proxy
                os.environ["http_proxy"] = http_proxy

        for env_key in ("NO_PROXY", "no_proxy"):
            existing = [p.strip() for p in os.environ.get(env_key, "").split(",") if p.strip()]
            for host in ("127.0.0.1", "localhost"):
                if host not in existing:
                    existing.append(host)
            os.environ[env_key] = ",".join(existing)
    except Exception:
        pass


def _sync_macos_system_proxies_to_env():
    """
    macOS / Linux 原生 GUI 应用启动子进程时默认可能不包含终端的 HTTP_PROXY / HTTPS_PROXY 环境变量，
    而 websocket-client (Jupyter 内核 WebSocket 通道) 仅从 os.environ 读取代理配置。
    此处自动读取 macOS / Windows / Linux 系统级代理 (scutil --proxy / Internet Settings / gsettings / urllib.request.getproxies) 并注入环境变量。
    """
    _inject_system_proxies_into_environ()
    try:
        if sys.platform.startswith("linux") and not (os.environ.get("http_proxy") or os.environ.get("HTTP_PROXY")):
            import subprocess
            mode = subprocess.run(
                ["gsettings", "get", "org.gnome.system.proxy", "mode"],
                capture_output=True, text=True, timeout=2
            ).stdout.strip().strip("'")
            if mode == "manual":
                for k in ("http", "https"):
                    host = subprocess.run(
                        ["gsettings", "get", f"org.gnome.system.proxy.{k}", "host"],
                        capture_output=True, text=True, timeout=2
                    ).stdout.strip().strip("'")
                    port_raw = subprocess.run(
                        ["gsettings", f"get", f"org.gnome.system.proxy.{k}", "port"],
                        capture_output=True, text=True, timeout=2
                    ).stdout.strip()
                    port = port_raw.split()[-1].strip("'") if port_raw else ""
                    if host and port and port.isdigit() and int(port) > 0:
                        proxy_url = f"http://{host}:{port}"
                        os.environ.setdefault(f"{k}_proxy", proxy_url)
                        os.environ.setdefault(f"{k.upper()}_PROXY", proxy_url)
    except Exception:
        pass


_sync_macos_system_proxies_to_env()
os.environ.setdefault("COLAB_CLI_REQUEST_TIMEOUT", "75")

import colab_cli.auth as _colab_auth
import colab_cli.common as _colab_common
from colab_cli.auth import PUBLIC_SCOPES, REMOTE_REDIRECT_URI
from colab_cli.common import state
from colab_cli.client import (
    Accelerator,
    Variant,
    Shape,
    resolve_assign_shape,
    PostAssignmentResponse,
    ColabRequestError,
    TooManyAssignmentsError,
)
from colab_cli.utils import get_status_code
from colab_cli.state import SessionState
from colab_cli.runtime import ColabRuntime
from colab_cli.contents import ContentsClient

TOKEN_CONFIG_PATH = getattr(
    _colab_auth,
    "TOKEN_CONFIG_PATH",
    getattr(_colab_auth, "LEGACY_TOKEN_PATH", os.path.expanduser("~/.config/colab-cli/token.json")),
)


def _load_client_config() -> dict:
    cfg_path = os.path.expanduser("~/.colab-cli-oauth-config.json")
    if os.path.exists(cfg_path):
        with open(cfg_path, "r", encoding="utf-8") as f:
            return json.load(f)
    res = resources.files("colab_cli").joinpath("oauth_config.json")
    return json.loads(res.read_text(encoding="utf-8"))


def _write_private_atomic(path: str, content: str) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    try:
        if os.name != "nt":
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
        else:
            with open(tmp_path, "w", encoding="utf-8") as f:
                f.write(content)
        os.replace(tmp_path, path)
        if os.name != "nt":
            with contextlib.suppress(OSError):
                os.chmod(path, 0o600)
    except Exception:
        with contextlib.suppress(OSError):
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        raise


def _save_token_file(creds: Credentials, token_path: str = TOKEN_CONFIG_PATH) -> None:
    """持久化 OAuth 凭据至本地私有配置文件（原子替换+0600权限），避免并发写截断。"""
    _write_private_atomic(token_path, creds.to_json())


def _delete_keyring_token() -> None:
    """尽最大努力清理 google-colab-cli 0.8+ 系统密钥环中的残留 OAuth 令牌，避免退出或换号后串号。"""
    try:
        import keyring

        svc = getattr(_colab_auth, "KEYRING_SERVICE_NAME", "google-colab-cli")
        usr = getattr(_colab_auth, "KEYRING_USERNAME", "oauth_token")
        runner = getattr(_colab_auth, "_run_with_timeout", None)
        if callable(runner):
            runner(keyring.delete_password, svc, usr, timeout=3.0)
        else:
            keyring.delete_password(svc, usr)
    except Exception:
        pass


def _load_saved_credentials(token_path: str = TOKEN_CONFIG_PATH) -> Credentials | None:
    """统一读取并自动续期 OAuth 凭据，兼容 colab-cli 0.7.x 文件与 0.8.x Keyring 存储。"""
    try:
        creds = None
        if os.path.exists(token_path):
            creds = Credentials.from_authorized_user_file(token_path, PUBLIC_SCOPES)
        elif token_path == TOKEN_CONFIG_PATH and hasattr(_colab_auth, "_get_token_from_keyring"):
            try:
                raw_tok = _colab_auth._get_token_from_keyring()
                if raw_tok:
                    creds = Credentials.from_authorized_user_info(json.loads(raw_tok), PUBLIC_SCOPES)
                    _save_token_file(creds, token_path)
            except Exception:
                creds = None

        if not creds:
            return None
        if creds.valid:
            return creds
        if creds.expired and creds.refresh_token:
            creds.refresh(Request())
            _save_token_file(creds, token_path)
            return creds
    except Exception:
        return None
    return None


def _headless_get_authorized_session(*_args, **_kwargs) -> AuthorizedSession:
    """无头桥接专用鉴权入口：阻止 colab-cli 0.8+ 在后台触发交互式 input() 或删除 token.json。"""
    creds = _load_saved_credentials(TOKEN_CONFIG_PATH)
    if not creds:
        raise RuntimeError("尚未绑定或 Google 授权已过期，请重新点击绑定登录")
    return AuthorizedSession(creds)


_colab_auth.get_credentials = _headless_get_authorized_session
_colab_common.get_credentials = _headless_get_authorized_session


def _has_valid_token() -> bool:
    return _load_saved_credentials(TOKEN_CONFIG_PATH) is not None


PKCE_VERIFIER_PATH = os.path.expanduser("~/.config/colab-cli/pkce_verifier.txt")
ACCOUNT_PROFILE_CACHE_PATH = os.path.expanduser("~/.config/colab-cli/account_profile.json")
RCLONE_DRIVE_CONF_PATH = os.path.expanduser("~/.config/colab-cli/rclone_drive.conf")


def _clear_local_session_store():
    """切换或退出 Google 账号时，清理本地缓存的旧账号 Colab 会话记录"""
    try:
        with _quiet_colab_cli():
            existing = state.store.list()
            if isinstance(existing, dict):
                names = list(existing.keys())
            elif isinstance(existing, list):
                names = [getattr(item, "name", None) for item in existing]
            else:
                names = []
            for name in names:
                if name:
                    state.store.remove(name)
    except Exception:
        pass
    state._client = None
    state._sessions = None


def _get_account_email() -> str:
    """获取当前绑定 Google 账号邮箱（按 refresh_token 指纹本地缓存，避免重复请求）"""
    creds = _load_saved_credentials(TOKEN_CONFIG_PATH)
    if not creds:
        return ""
    try:
        tok_fp = (creds.refresh_token or creds.token or "")[-20:]
        if tok_fp and os.path.exists(ACCOUNT_PROFILE_CACHE_PATH):
            try:
                with open(ACCOUNT_PROFILE_CACHE_PATH, "r", encoding="utf-8") as cf:
                    cached = json.load(cf)
                if cached.get("fp") == tok_fp and cached.get("email"):
                    return str(cached["email"])
            except Exception:
                pass
        if creds.token:
            r = requests.get(
                "https://www.googleapis.com/oauth2/v2/userinfo",
                headers={"Authorization": f"Bearer {creds.token}"},
                timeout=5,
            )
            if r.status_code == 200:
                email = str(r.json().get("email") or "").strip()
                if email and tok_fp:
                    os.makedirs(os.path.dirname(ACCOUNT_PROFILE_CACHE_PATH), exist_ok=True)
                    with open(ACCOUNT_PROFILE_CACHE_PATH, "w", encoding="utf-8") as cf:
                        json.dump({"fp": tok_fp, "email": email}, cf)
                return email
    except Exception:
        pass
    return ""


def cmd_auth_url():
    try:
        client_config = _load_client_config()
        flow = InstalledAppFlow.from_client_config(client_config, PUBLIC_SCOPES)
        flow.redirect_uri = REMOTE_REDIRECT_URI
        # 显式传入 select_account consent，强制弹出 Google 多账号选择器以支持自由切换账号
        auth_url, _ = flow.authorization_url(prompt="select_account consent", token_usage="remote")
        if getattr(flow, "code_verifier", None):
            _write_private_atomic(PKCE_VERIFIER_PATH, flow.code_verifier)
        print(json.dumps({"ok": True, "auth_url": auth_url}))
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)}))


def cmd_auth_code(code: str):
    try:
        prev_email = ""
        if os.path.exists(ACCOUNT_PROFILE_CACHE_PATH):
            try:
                with open(ACCOUNT_PROFILE_CACHE_PATH, "r", encoding="utf-8") as cf:
                    prev_email = str(json.load(cf).get("email") or "").strip().lower()
            except Exception:
                prev_email = ""

        client_config = _load_client_config()
        flow = InstalledAppFlow.from_client_config(client_config, PUBLIC_SCOPES)
        flow.redirect_uri = REMOTE_REDIRECT_URI
        if os.path.exists(PKCE_VERIFIER_PATH):
            with open(PKCE_VERIFIER_PATH, "r", encoding="utf-8") as f:
                flow.code_verifier = f.read().strip()
        flow.fetch_token(code=code.strip())
        creds = flow.credentials
        _clear_local_session_store()
        _delete_keyring_token()
        for p in (ACCOUNT_PROFILE_CACHE_PATH, PKCE_VERIFIER_PATH):
            if os.path.exists(p):
                try:
                    os.remove(p)
                except Exception:
                    pass
        _save_token_file(creds)
        new_email = _get_account_email().strip().lower()
        # 仅当明确确认为同一 Google 账号时保留已有 rclone_drive.conf；切换账号或无法确认身份时强制清理旧云盘凭据
        if (not prev_email or not new_email or prev_email != new_email) and os.path.exists(RCLONE_DRIVE_CONF_PATH):
            with contextlib.suppress(Exception):
                os.remove(RCLONE_DRIVE_CONF_PATH)
        return cmd_auth_status()
    except Exception as e:
        print(json.dumps({"ok": False, "logged_in": False, "error": str(e)}))


def cmd_auth_logout():
    _clear_local_session_store()
    _delete_keyring_token()
    for p in (TOKEN_CONFIG_PATH, PKCE_VERIFIER_PATH, ACCOUNT_PROFILE_CACHE_PATH, RCLONE_DRIVE_CONF_PATH):
        if os.path.exists(p):
            try:
                os.remove(p)
            except Exception:
                pass
    print(json.dumps({"ok": True, "logged_in": False, "email": ""}))


@contextlib.contextmanager
def _quiet_colab_cli():
    """将 colab_cli 内部 typer.echo (如 Pruned stale local session) 重定向至 stderr，保持 stdout 纯净 JSON 输出"""
    with contextlib.redirect_stdout(sys.stderr):
        yield


def _safe_sync_sessions():
    for attempt in range(3):
        try:
            with _quiet_colab_cli():
                # 重置 colab_cli 进程内缓存，确保每次都重新读取 sessions.json 并对比云端最新分配
                state._sessions = None
                return state.sync_sessions()
        except Exception:
            if attempt == 2:
                try:
                    with _quiet_colab_cli():
                        listed = state.store.list()
                except Exception:
                    listed = []
                if isinstance(listed, dict):
                    cached = dict(listed)
                else:
                    cached = {s.name: s for s in listed if getattr(s, "name", None)}
                return cached, []
            time.sleep(1.2)


def cmd_auth_status():
    if not _has_valid_token():
        print(json.dumps({"ok": True, "logged_in": False}))
        return

    try:
        info = state.client.get_consumption_user_info()
        local_sessions, assignments = _safe_sync_sessions()
        name_by_ep = {s.endpoint: s.name for s in local_sessions.values()}
        sess_list = []
        for a in assignments:
            sess_list.append({
                "name": name_by_ep.get(a.endpoint, "colab-vm"),
                "endpoint": a.endpoint,
                "accelerator": a.accelerator.value,
                "variant": a.variant.name,
                "shape": a.machine_shape.name,
            })

        email = _get_account_email()
        print(json.dumps({
            "ok": True,
            "logged_in": True,
            "email": email,
            "paid_balance": round(float(info.paid_compute_units_balance), 2),
            "burn_rate_hourly": round(float(info.consumption_rate_hourly), 2),
            "active_assignments": int(info.assignments_count),
            "sessions": sess_list,
        }))
    except Exception as e:
        print(json.dumps({
            "ok": False,
            "logged_in": True,
            "email": _get_account_email(),
            "error": str(e),
        }))


ADC_PUBLIC_CLIENT_PREFIX = "764086051850-"


def _build_rclone_drive_conf(token_path: str = TOKEN_CONFIG_PATH) -> str:
    """
    当用户配置了自有 Google Cloud OAuth Client（或显式携带 quota_project_id）时，
    生成云端 rclone Google Drive 备用配置。
    注：colab-cli 内置的公共 ADC Client (764086051850-*) 未绑定 quota_project 时访问
    drive.googleapis.com 会被 Google 直接返回 403 SERVICE_DISABLED，此时跳过 rclone 配置，
    生成的成片由客户端自动拉取保存至本地电脑。
    """
    if not os.path.exists(token_path):
        if token_path == TOKEN_CONFIG_PATH:
            if not _load_saved_credentials(token_path) or not os.path.exists(token_path):
                return ""
        else:
            return ""
    try:
        with open(token_path, "r", encoding="utf-8") as rf:
            pre_raw = json.load(rf)
        pre_cid = str(pre_raw.get("client_id") or "").strip()
        pre_qp = str(pre_raw.get("quota_project_id") or "").strip()
        if pre_cid.startswith(ADC_PUBLIC_CLIENT_PREFIX) and not pre_qp:
            return ""

        creds = Credentials.from_authorized_user_file(token_path, PUBLIC_SCOPES)
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
            with open(token_path, "w", encoding="utf-8") as f:
                f.write(creds.to_json())
        raw = json.loads(creds.to_json())
        client_id = str(raw.get("client_id") or "").strip()
        quota_project = str(raw.get("quota_project_id") or "").strip()
        if client_id.startswith(ADC_PUBLIC_CLIENT_PREFIX) and not quota_project:
            return ""
        scopes = raw.get("scopes") or []
        drive_scope = "drive" if any(s.endswith("/drive") for s in scopes) else (
            "drive.file" if any("drive.file" in s for s in scopes) else ""
        )
        if not drive_scope or not raw.get("token") or not raw.get("refresh_token"):
            return ""
        tok_obj = {
            "access_token": raw["token"],
            "token_type": "Bearer",
            "refresh_token": raw["refresh_token"],
        }
        if raw.get("expiry"):
            tok_obj["expiry"] = raw["expiry"]
        lines = [
            "[easycolab_gdrive]",
            "type = drive",
            f"client_id = {client_id}",
            f"client_secret = {raw.get('client_secret', '')}",
            f"scope = {drive_scope}",
            f"token = {json.dumps(tok_obj, separators=(',', ':'))}",
            "",
        ]
        return "\n".join(lines)
    except Exception:
        return ""


def _load_or_build_rclone_drive_conf() -> str:
    """
    优先读取本地已持久化保存的 Google Drive rclone OAuth 配置 (~/.config/colab-cli/rclone_drive.conf)，
    若不存在则回退尝试从自有 OAuth client_id 构造配置。
    """
    if os.path.exists(RCLONE_DRIVE_CONF_PATH):
        try:
            with open(RCLONE_DRIVE_CONF_PATH, "r", encoding="utf-8", errors="ignore") as rf:
                txt = rf.read()
            if "[easycolab_gdrive]" in txt and "refresh_token" in txt and ADC_PUBLIC_CLIENT_PREFIX not in txt:
                return txt
        except Exception:
            pass
    return _build_rclone_drive_conf()


def _unassign_endpoints_and_wait_quota_release(endpoints: list[str], wait_s: float = 8.0) -> int:
    """
    去重释放指定云端 endpoint 列表，并轮询 list_assignments 等待 Google 配额账本真正注销这些实例。
    避免前脚刚调 unassign、后脚立刻调 assign 时因 Google 后端秒级延迟导致 G4/H100 配额仍显示占用而报 503/412。
    """
    unique_eps = []
    seen = set()
    for ep in endpoints:
        if ep and ep not in seen:
            seen.add(ep)
            unique_eps.append(ep)
    if not unique_eps:
        return 0

    stopped_count = 0
    for ep in unique_eps:
        try:
            state.client.unassign(ep)
            stopped_count += 1
        except Exception:
            pass

    if wait_s > 0:
        deadline = time.time() + wait_s
        target_set = set(unique_eps)
        while time.time() < deadline:
            try:
                remaining = {a.endpoint for a in state.client.list_assignments()}
                if not (remaining & target_set):
                    break
            except Exception:
                break
            time.sleep(1.5)
    return stopped_count


def cmd_stop_all():
    if not _has_valid_token():
        print(json.dumps({"ok": False, "error": "尚未登录 Google Colab CLI"}))
        return

    try:
        local_sessions, assignments = _safe_sync_sessions()
        endpoints_to_release: list[str] = []
        for s in list(local_sessions.values()):
            try:
                with _quiet_colab_cli():
                    rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id)
                    try:
                        rt.execute_code(
                            "import os, subprocess, urllib.request\n"
                            "for _p in (27860, 7860):\n"
                            "    try:\n"
                            "        urllib.request.urlopen(urllib.request.Request("
                            "f'http://127.0.0.1:{_p}/minimax_api/comfyui/sync_drive', "
                            "data=b'{}', headers={'Content-Type':'application/json'}, method='POST'), timeout=18)\n"
                            "        break\n"
                            "    except Exception:\n"
                            "        pass\n"
                            "try:\n"
                            "    os.sync()\n"
                            "except Exception:\n"
                            "    pass\n"
                            "try:\n"
                            "    if os.path.isdir('/content/drive/MyDrive'):\n"
                            "        try:\n"
                            "            from google.colab import drive\n"
                            "            drive.flush_and_unmount()\n"
                            "        except Exception:\n"
                            "            pass\n"
                            "        subprocess.run(['bash', '-lc', 'fusermount3 -uz /content/drive/MyDrive || fusermount -uz /content/drive/MyDrive || umount /content/drive/MyDrive'], check=False)\n"
                            "except Exception:\n"
                            "    pass\n",
                            allow_stdin=False,
                            timeout=30,
                        )
                    except Exception:
                        pass
                    rt.stop(shutdown_kernel=True)
            except Exception:
                pass
            if getattr(s, "endpoint", None):
                endpoints_to_release.append(s.endpoint)
            with _quiet_colab_cli():
                state.store.remove(s.name)

        # 同时清理所有未在本地登记的云端孤儿实例 (Orphan VMs)，去重并等待配额归零
        for a in assignments:
            if getattr(a, "endpoint", None):
                endpoints_to_release.append(a.endpoint)

        stopped_count = _unassign_endpoints_and_wait_quota_release(endpoints_to_release, wait_s=8.0)

        info = state.client.get_consumption_user_info()
        print(json.dumps({
            "ok": True,
            "stopped_count": stopped_count,
            "paid_balance": round(float(info.paid_compute_units_balance), 2),
            "burn_rate_hourly": round(float(info.consumption_rate_hourly), 2),
            "active_assignments": int(info.assignments_count),
            "message": f"🛑 已彻底释放全部云端实例！当前计费速率: {info.consumption_rate_hourly:.2f} CU/小时",
        }))
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)}))


def _wait_for_runtime_ready(session: SessionState, timeout_s: int = 45) -> bool:
    """
    等待新分配的 Colab 容器内部 Jupyter Server (/api/kernels) 完成启动。
    规避容器刚启动前几秒出现的 SSLEOFError / ConnectionReset / 502 / 503。
    若检测到 404 (实例如已被销毁)，立即返回 False 以便重新分配新实例。
    """
    base_url = session.url.rstrip("/")
    probe_url = f"{base_url}/api/kernels"
    headers = {
        "Accept": "application/json",
        "X-Colab-Client-Agent": "colab-cli",
        "X-Colab-Runtime-Proxy-Token": session.token,
        "Authorization": f"Bearer {session.token}",
    }
    params = {"authuser": "0", "colab-runtime-proxy-token": session.token}
    deadline = time.time() + timeout_s
    not_found_count = 0

    while time.time() < deadline:
        try:
            r = requests.get(probe_url, headers=headers, params=params, timeout=8)
            if r.status_code == 200:
                return True
            if r.status_code in (404, 410):
                not_found_count += 1
                if not_found_count >= 2:
                    return False
        except requests.exceptions.RequestException:
            pass
        time.sleep(2.0)
    return False


GPU_ACCEL_MAP = {
    "h100": Accelerator.H100,
    "g4": Accelerator.G4,
    "a100": Accelerator.A100,
    "l4": Accelerator.L4,
    "t4": Accelerator.T4,
}


def _resolve_gpu_accel(gpu_type: str) -> Accelerator:
    return GPU_ACCEL_MAP.get((gpu_type or "g4").strip().lower(), Accelerator.G4)


def _gpu_display_label(accel: Accelerator) -> str:
    if accel == Accelerator.G4:
        return "G4 (RTX PRO 6000 · 96GB)"
    return accel.value


def _candidate_shapes_for_accel(accel: Accelerator) -> list:
    """
    为各型号 GPU 提供主备机器内存规格 (Shape) 候选序列：
    - G4 / H100：首选不传 shape (默认大内存标准池，避免部分区域对 shape=hm 报 400)，若遇 503 库存不足自动尝试 HIGH_RAM 池；
    - A100 / T4：首选 HIGH_RAM 大内存池，若遇 400/503 自动降级尝试标准内存池；
    - L4：官方固定单规格 (HIGH_MEM_ONLY_ACCELERATORS)，仅使用 None。
    """
    if accel == Accelerator.L4:
        return [None]
    if accel in (Accelerator.G4, Accelerator.H100):
        return [None, Shape.HIGH_RAM]
    primary = resolve_assign_shape(accel, high_mem=True)
    return [primary, None] if primary is not None else [None]


def _session_from_listed_assignment(a, session_name: str = "easycolab", existing: SessionState | None = None) -> SessionState:
    return SessionState(
        name=existing.name if existing and getattr(existing, "name", None) else session_name,
        token=a.runtime_proxy_info.token,
        url=a.runtime_proxy_info.url,
        endpoint=a.endpoint,
        token_expires_at=a.runtime_proxy_info.expires_at(),
        kernel_id=getattr(existing, "kernel_id", None) if existing and existing.endpoint == a.endpoint else None,
        session_id=(
            getattr(existing, "session_id", None)
            if existing and existing.endpoint == a.endpoint and getattr(existing, "session_id", None)
            else uuid.uuid4().hex
        ),
        variant=Variant.GPU.value,
        accelerator=a.accelerator.value,
        machine_shape=Shape.HIGH_RAM.name if a.machine_shape == Shape.HIGH_RAM else Shape.STANDARD.name,
    )


def _try_adopt_matching_cloud_assignment(accel: Accelerator, session_name: str = "easycolab") -> SessionState | None:
    """
    当 POST /tun/m/assign 出现网关 504 / ReadTimeout / 503 重试时，立即核对云端真实 list_assignments()：
    若 Google 后端实际上已在后台完成该型号机器分配，直接纳管返回，杜绝产生孤儿机器占满高配 GPU 名额。
    """
    try:
        assignments = state.client.list_assignments()
    except Exception:
        return None
    for a in assignments:
        if a.accelerator == accel:
            s = _session_from_listed_assignment(a, session_name=session_name)
            with _quiet_colab_cli():
                state.store.add(s)
            return s
    return None


@contextlib.contextmanager
def _single_shot_colab_assign():
    """禁用 colab_cli 内部静默阻塞 70 秒的英文重试循环，交由 EasyColab 透明重试并实时对账云端分配"""
    prev_retries = os.environ.get("COLAB_CLI_ASSIGN_RETRIES")
    os.environ["COLAB_CLI_ASSIGN_RETRIES"] = "0"
    try:
        yield
    finally:
        if prev_retries is None:
            os.environ.pop("COLAB_CLI_ASSIGN_RETRIES", None)
        else:
            os.environ["COLAB_CLI_ASSIGN_RETRIES"] = prev_retries


def _allocate_fresh_session(session_name: str, gpu_type: str) -> SessionState:
    accel = _resolve_gpu_accel(gpu_type)
    gpu_desc = _gpu_display_label(accel)
    shape_candidates = list(_candidate_shapes_for_accel(accel))
    rejected_400_shapes = set()
    nbh_by_shape = {sh: uuid.uuid4() for sh in shape_candidates}

    print(f"WAKE_LOG: 🚀 正在向 Google Colab 申请分配 {gpu_desc} 实例...", flush=True)

    max_attempts = 3
    retry_delays = [6.0, 10.0]
    attempt = 0
    shape_idx = 0
    cleaned_412_orphans = False
    last_err_tag = "HTTP 503"
    res = None
    chosen_shape = shape_candidates[0]

    while attempt < max_attempts:
        valid_shapes = [sh for sh in shape_candidates if sh not in rejected_400_shapes] or [None]
        chosen_shape = valid_shapes[shape_idx % len(valid_shapes)]
        nbh = nbh_by_shape.setdefault(chosen_shape, uuid.uuid4())

        try:
            with _quiet_colab_cli(), _single_shot_colab_assign():
                res = state.client.assign(nbh, variant=Variant.GPU, accelerator=accel, shape=chosen_shape)
            break
        except TooManyAssignmentsError as quota_err:
            adopted = _try_adopt_matching_cloud_assignment(accel, session_name=session_name)
            if adopted is not None:
                print(f"WAKE_LOG: ✅ 检测到云端已在后台完成 {accel.value} 实例分配，直接接管！", flush=True)
                return adopted
            if not cleaned_412_orphans:
                cleaned_412_orphans = True
                try:
                    lingering = [a.endpoint for a in state.client.list_assignments() if a.endpoint]
                except Exception:
                    lingering = []
                if lingering:
                    print("WAKE_LOG: 🧹 检测到账号下残留未释放实例占用并发名额，正在自动清理后重试...", flush=True)
                    _unassign_endpoints_and_wait_quota_release(lingering, wait_s=8.0)
                    continue
            raise RuntimeError(
                f"Google Colab 拒绝分配 {gpu_desc} (HTTP 412)：当前账号并发实例数已达上限，或该时段高配机型触发临时配额限制。"
                f"请确认未在其他浏览器标签页占用实例，稍后重试或临时切换为 A100 / L4。"
            ) from quota_err
        except (ColabRequestError, requests.exceptions.RequestException) as req_err:
            status = get_status_code(req_err) if isinstance(req_err, ColabRequestError) else None

            # 1) 无论报 504/503/ReadTimeout，第一时间检查云端是否其实已经分配成功
            adopted = _try_adopt_matching_cloud_assignment(accel, session_name=session_name)
            if adopted is not None:
                print(f"WAKE_LOG: ✅ 检测到云端已在后台完成 {accel.value} 实例分配，直接接管！", flush=True)
                return adopted

            # 2) 若当前机器规格报 400 Bad Request（如部分池不支持 shape=hm），立即切换候选规格且不消耗重试次数
            if status == 400 and chosen_shape is not None and None not in rejected_400_shapes:
                rejected_400_shapes.add(chosen_shape)
                shape_idx = 0
                continue
            if status == 400:
                raise RuntimeError(
                    f"Google Colab 后端拒绝分配 {gpu_desc} (HTTP 400)：当前账号订阅等级可能暂不支持该机型或可用计算单元不足，"
                    f"建议切换为 A100 / L4 / T4 实例。"
                ) from req_err

            retryable = isinstance(req_err, requests.exceptions.RequestException) or status in (429, 500, 502, 503, 504)
            if not retryable:
                raise

            last_err_tag = f"HTTP {status}" if status else type(req_err).__name__
            attempt += 1
            shape_idx += 1
            if attempt >= max_attempts:
                break

            delay = retry_delays[min(attempt - 1, len(retry_delays) - 1)]
            print(
                f"WAKE_LOG: ⏳ Google Colab 当前区域 {gpu_desc} 算力池繁忙 ({last_err_tag})，"
                f"{delay:.0f} 秒后进行第 {attempt + 1}/{max_attempts} 次申请...",
                flush=True,
            )
            time.sleep(delay)
            adopted_after_wait = _try_adopt_matching_cloud_assignment(accel, session_name=session_name)
            if adopted_after_wait is not None:
                print(f"WAKE_LOG: ✅ 检测到云端已完成 {accel.value} 实例分配，直接接管！", flush=True)
                return adopted_after_wait

    if res is None:
        raise RuntimeError(
            f"Google Colab 云端当前时段 {gpu_desc} 算力池库存不足 ({last_err_tag})，连续 {max_attempts} 次申请均未分到机器"
            f"（属于 Colab 官方高配机型时段性缺货，非本地客户端故障）。建议稍等几分钟再试，或在左侧临时切换为 A100 / L4 实例。"
        )

    if isinstance(res, PostAssignmentResponse):
        token = res.runtime_proxy_info.token
        url = res.runtime_proxy_info.url
        endpoint = res.endpoint
        exp = res.runtime_proxy_info.expires_at()
    else:
        token = res.runtime_proxy_info.token if hasattr(res, "runtime_proxy_info") else getattr(res, "runtime_proxy_token", "")
        url = res.runtime_proxy_info.url if hasattr(res, "runtime_proxy_info") else ""
        endpoint = res.endpoint
        exp = res.runtime_proxy_info.expires_at() if hasattr(res, "runtime_proxy_info") else None

    s = SessionState(
        name=session_name,
        token=token,
        url=url,
        endpoint=endpoint,
        token_expires_at=exp,
        session_id=uuid.uuid4().hex,
        variant=Variant.GPU.value,
        accelerator=accel.value,
        machine_shape=Shape.HIGH_RAM.name if chosen_shape == Shape.HIGH_RAM else Shape.STANDARD.name,
    )
    with _quiet_colab_cli():
        state.store.add(s)
    print(f"WAKE_LOG: ✅ 成功分配 {accel.value} 云端虚拟机！正在等待容器内核就绪...", flush=True)
    return s


def _parse_colab_xssi_json(raw_text: str) -> dict:
    txt = (raw_text or "").lstrip()
    if txt.startswith(")]}'"):
        txt = txt.split("\n", 1)[-1]
    if not txt.strip():
        return {}
    try:
        obj = json.loads(txt)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _open_url_in_system_browser(url: str) -> None:
    try:
        if webbrowser.open(url):
            return
    except Exception:
        pass
    if sys.platform == "darwin":
        with contextlib.suppress(Exception):
            subprocess.run(
                ["open", url],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )


def _extract_rclone_authorize_token_json(raw_text: str) -> str:
    """
    解析 rclone authorize 输出中 ---> ... <--- 之间的凭证块，
    兼容原始 JSON 格式以及新版 Base64 编码 JSON 格式，返回紧凑 JSON 字符串。
    """
    m = re.search(r"--->\s*(.+?)\s*<---", raw_text or "", re.DOTALL)
    if not m:
        return ""
    blob = m.group(1).strip()
    if not blob:
        return ""

    if blob.startswith("{"):
        try:
            obj = json.loads(blob)
            if isinstance(obj, dict) and obj.get("access_token"):
                return json.dumps(obj, separators=(",", ":"))
        except Exception:
            return ""
        return ""

    cleaned = re.sub(r"\s+", "", blob)
    if not cleaned:
        return ""
    try:
        b64_norm = cleaned.replace("+", "-").replace("/", "_")
        padded = b64_norm + ("=" * (-len(b64_norm) % 4))
        decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="strict")
        outer = json.loads(decoded)
        if not isinstance(outer, dict):
            return ""
        tok = outer.get("token")
        if isinstance(tok, str):
            tok = json.loads(tok)
        if isinstance(tok, dict) and tok.get("access_token"):
            return json.dumps(tok, separators=(",", ":"))
        if outer.get("access_token"):
            return json.dumps(outer, separators=(",", ":"))
    except Exception:
        pass
    return ""


def _exec_isolated_vm_code(target_session: SessionState, code: str, timeout: int = 90, retries: int = 3) -> list[dict]:
    """使用独立临时内核与随机 session_id 在云端执行一次性脚本，不与保活 WebSocket 冲突，内置断线自动重试。"""
    last_err = None
    max_attempts = max(1, int(retries))
    for attempt in range(max_attempts):
        rt = None
        try:
            with _quiet_colab_cli():
                rt = ColabRuntime(
                    target_session.url,
                    target_session.token,
                    session_name=target_session.name,
                    history=state.history,
                    kernel_id=None,
                    session_id=uuid.uuid4().hex,
                )
            with _quiet_colab_cli():
                return rt.execute_code(code, allow_stdin=False, timeout=timeout)
        except Exception as exc:
            last_err = exc
            if attempt + 1 < max_attempts:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
        finally:
            if rt is not None:
                with contextlib.suppress(Exception), _quiet_colab_cli():
                    try:
                        rt.stop(shutdown_kernel=True)
                    except TypeError:
                        rt.stop()
    if last_err is not None:
        raise last_err
    return []


def _extract_drive_ok_from_outputs(outputs) -> tuple[bool, str]:
    for out in outputs or []:
        txt = out.get("text") or ""
        for line in txt.splitlines():
            if line.startswith("EASYCOLAB_DRIVE_OK:"):
                return True, line.split(":", 1)[1].strip()
    return False, ""


def _extract_drive_fail_from_outputs(outputs) -> str:
    for out in outputs or []:
        txt = out.get("text") or ""
        for line in txt.splitlines():
            if line.startswith("EASYCOLAB_DRIVE_FAIL:"):
                return line.split(":", 1)[1].strip()
    return ""


def _mount_rclone_conf_on_vm(target_session: SessionState, conf_text: str, log_fn=None) -> tuple[bool, str]:
    """上传 rclone_drive.conf 至云端容器并通过 FUSE 挂载 Google Drive 到 /content/drive/MyDrive。"""
    if not conf_text:
        return False, "缺少 rclone 配置"

    tmp_rc_fd, tmp_rc_path = tempfile.mkstemp(prefix="easycolab_rc_", suffix=".conf")
    try:
        with os.fdopen(tmp_rc_fd, "w", encoding="utf-8") as rcf:
            rcf.write(conf_text)
        os.chmod(tmp_rc_path, 0o600)
        with _quiet_colab_cli():
            ContentsClient(target_session).upload(tmp_rc_path, "content/.easycolab_rclone.conf")
    finally:
        if os.path.exists(tmp_rc_path):
            with contextlib.suppress(Exception):
                os.remove(tmp_rc_path)

    vm_mount_code = r"""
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
"""
    outputs = _exec_isolated_vm_code(target_session, vm_mount_code, timeout=120)
    ok, free_gb = _extract_drive_ok_from_outputs(outputs)
    if ok:
        msg = f"✅ Google Drive 云盘已自动挂载 (/content/drive/MyDrive，可用空间 {free_gb} GB)！"
        if log_fn:
            log_fn(msg)
        return True, msg
    fail_reason = _extract_drive_fail_from_outputs(outputs)
    err_msg = f"⚠️ Google Drive rclone 挂载未成功 ({fail_reason})" if fail_reason else "⚠️ Google Drive rclone 挂载未成功"
    if log_fn:
        log_fn(err_msg)
    return False, err_msg


def _authorize_rclone_drive_via_loopback(target_session: SessionState, log_fn=None) -> str:
    """
    通过云端 rclone authorize + Mac 本机 127.0.0.1:53682 回环接力完成一次 Google Drive OAuth 授权，
    并将永久凭证保存至 ~/.config/colab-cli/rclone_drive.conf。
    """
    if log_fn is None:
        log_fn = lambda msg: print(f"WAKE_LOG: {msg}", flush=True)

    step_a_code = r"""
import os, re, shutil, subprocess, time, urllib.request, urllib.error, contextlib

if not shutil.which("rclone"):
    subprocess.run(
        ["bash", "-lc", "curl -fsSL https://downloads.rclone.org/rclone-current-linux-amd64.zip -o /tmp/rclone.zip && unzip -q -o /tmp/rclone.zip -d /tmp && cp /tmp/rclone-*-linux-amd64/rclone /usr/local/bin/rclone && chmod +x /usr/local/bin/rclone && rm -rf /tmp/rclone*"],
        check=False,
    )

subprocess.run(["bash", "-lc", "pkill -9 -f '[r]clone authorize' || true"], check=False)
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
"""
    outs_a = _exec_isolated_vm_code(target_session, step_a_code, timeout=90)
    google_url = ""
    step_a_err = ""
    for out in outs_a:
        for line in (out.get("text") or "").splitlines():
            if line.startswith("EASYCOLAB_RC_AUTH_URL:"):
                google_url = line.split(":", 1)[1].strip()
                break
            if line.startswith("EASYCOLAB_RC_AUTH_ERR:"):
                step_a_err = line.split(":", 1)[1].strip()
    if not google_url:
        detail = f" ({step_a_err})" if step_a_err else ""
        log_fn(f"⚠️ 未能获取 Google Drive 回环授权链接{detail}")
        return ""

    callback_state = {"path": ""}

    class _ReusableHTTPServer(http.server.HTTPServer):
        allow_reuse_address = True

    class _CallbackHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if "code" in qs or "error" in qs:
                callback_state["path"] = self.path
                body_msg = (
                    "<h2>✅ Google Drive 云盘授权成功！</h2><p>EasyColab 正在自动挂载云盘并同步模型，现在可以关闭此页面。</p>"
                    if "code" in qs
                    else "<h2>⚠️ Google Drive 授权已取消</h2><p>可关闭此页面后在客户端重新点击「挂载云盘」。</p>"
                )
                html = f'<html><head><meta charset="utf-8"><title>EasyColab</title></head><body style="font-family:-apple-system,sans-serif;padding:48px;text-align:center;">{body_msg}</body></html>'
                payload = html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                self.send_response(204)
                self.end_headers()

    try:
        srv = _ReusableHTTPServer(("127.0.0.1", 53682), _CallbackHandler)
    except Exception as bind_err:
        log_fn(f"⚠️ 本地授权回调端口 53682 被占用：{bind_err}")
        return ""

    srv.timeout = 2.0
    try:
        log_fn("📂 首次挂载 Google Drive 需授权一次（授权后永久生效，后续换机自动静默挂载）：已在浏览器打开授权页，请点击「允许」...")
        _open_url_in_system_browser(google_url)
        deadline = time.time() + 180.0
        while time.time() < deadline and not callback_state["path"]:
            srv.handle_request()
    finally:
        with contextlib.suppress(Exception):
            srv.server_close()

    cb_path = callback_state["path"]
    if not cb_path:
        log_fn("⚠️ 等待 Google Drive 浏览器授权回调超时（180 秒内未收到回调）")
        return ""
    if "code=" not in cb_path:
        log_fn(f"⚠️ Google Drive 授权未完成或已取消（回调参数：{cb_path[:120]}）")
        return ""

    step_c_code = (
        f"CALLBACK_PATH = {repr(cb_path)}\n"
        + r"""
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
subprocess.run(["bash", "-lc", "pkill -9 -f '[r]clone authorize' || true"], check=False)
"""
    )
    outs_c = _exec_isolated_vm_code(target_session, step_c_code, timeout=60)
    vm_out = "\n".join(o.get("text") or "" for o in outs_c)
    token_json = _extract_rclone_authorize_token_json(vm_out)
    if not token_json:
        cb_errs = [
            ln.split(":", 1)[1].strip()
            for ln in vm_out.splitlines()
            if ln.startswith("EASYCOLAB_RC_CB_ERR:")
        ]
        err_lines = [
            ln.strip()
            for ln in vm_out.splitlines()
            if any(k in ln for k in ("Error:", "ERROR", "Failed", "failed", "Description:"))
        ]
        summary = " | ".join((cb_errs + err_lines)[-2:])[:240]
        log_fn(
            f"⚠️ 云端 rclone 换取 Google Drive 凭据失败：{summary}"
            if summary
            else "⚠️ 云端 rclone 换取 Google Drive 凭据失败（未输出有效 token）"
        )
        return ""

    conf_text = (
        "[easycolab_gdrive]\n"
        "type = drive\n"
        "scope = drive\n"
        f"token = {token_json}\n"
    )
    os.makedirs(os.path.dirname(RCLONE_DRIVE_CONF_PATH), mode=0o700, exist_ok=True)
    with open(RCLONE_DRIVE_CONF_PATH, "w", encoding="utf-8") as wf:
        wf.write(conf_text)
    with contextlib.suppress(OSError):
        os.chmod(RCLONE_DRIVE_CONF_PATH, 0o600)
    return conf_text


def _try_mount_google_drive_dfs_silent(target_session: SessionState, log_fn=None) -> tuple[bool, str]:
    """仅当账号或实例已具备静默授权凭据时，通过原生 DriveFS 无弹窗挂载 Google Drive。"""
    if log_fn is None:
        log_fn = lambda msg: print(f"WAKE_LOG: {msg}", flush=True)

    def _on_kid(kid):
        if not target_session.kernel_id:
            target_session.kernel_id = kid
            with _quiet_colab_cli():
                state.store.add(target_session)

    mount_code = r"""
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
"""

    def _run_mount_once(use_saved_kernel: bool):
        with _quiet_colab_cli():
            rt = ColabRuntime(
                target_session.url,
                target_session.token,
                session_name=target_session.name,
                history=state.history,
                kernel_id=target_session.kernel_id if use_saved_kernel else None,
                session_id=uuid.uuid4().hex,
                on_kernel_started=_on_kid if use_saved_kernel else None,
            )

        def _drivefs_hook(deserialize_msg, wsclient):
            content = deserialize_msg.get("content", {})
            if content.get("request", {}).get("authType") != "dfs_ephemeral":
                return False

            colab_msg_id = deserialize_msg.get("metadata", {}).get("colab_msg_id")
            base_params = {
                "authuser": "0",
                "authtype": "dfs_ephemeral",
                "version": "2",
                "dryrun": "true",
                "propagate": "true",
                "record": "false",
            }
            base_headers = {
                "Accept": "application/json",
                "X-Colab-Client-Agent": "colab-cli",
            }

            propagated = False
            try:
                colab_domain = getattr(getattr(state, "_client", None), "colab_domain", None) or "https://colab.research.google.com"
                prop_url = f"{colab_domain.rstrip('/')}/tun/m/credentials-propagation/{target_session.endpoint}"
                auth_sess = _headless_get_authorized_session()
                r_get = auth_sess.request("GET", prop_url, params=base_params, headers=base_headers, timeout=15)
                tok = str(_parse_colab_xssi_json(r_get.text).get("token") or "") if r_get.status_code == 200 else ""
                r_post = auth_sess.request(
                    "POST",
                    prop_url,
                    params=base_params,
                    headers={**base_headers, "x-goog-colab-token": tok},
                    files={"file_id": (None, "empty.ipynb")},
                    timeout=15,
                )
                if bool(_parse_colab_xssi_json(r_post.text).get("success")):
                    prop_params = {**base_params, "dryrun": "false"}
                    r_get2 = auth_sess.request("GET", prop_url, params=prop_params, headers=base_headers, timeout=15)
                    tok2 = str(_parse_colab_xssi_json(r_get2.text).get("token") or "") if r_get2.status_code == 200 else tok
                    r_prop = auth_sess.request(
                        "POST",
                        prop_url,
                        params=prop_params,
                        headers={**base_headers, "x-goog-colab-token": tok2},
                        files={"file_id": (None, "empty.ipynb")},
                        timeout=15,
                    )
                    propagated = r_prop.status_code == 200 and _parse_colab_xssi_json(r_prop.text).get("success") is not False
            except Exception:
                propagated = False

            val = {"type": "colab_reply", "colab_msg_id": colab_msg_id}
            if not propagated:
                val["error"] = "Drive authorization not ready silently"
            reply = wsclient.session.msg("input_reply", {"value": val})
            if "header" in deserialize_msg:
                reply["parent_header"] = deserialize_msg["header"]
            with contextlib.suppress(Exception):
                wsclient.stdin_channel.send(reply)
            return True

        rt.colab_request_hook = _drivefs_hook
        try:
            with _quiet_colab_cli():
                return rt.execute_code(
                    mount_code,
                    allow_stdin=True,
                    stdin_hook=lambda _prompt="": "",
                    timeout=50,
                )
        finally:
            with contextlib.suppress(Exception), _quiet_colab_cli():
                try:
                    rt.stop(shutdown_kernel=not use_saved_kernel)
                except TypeError:
                    rt.stop()

    try:
        try:
            outputs = _run_mount_once(use_saved_kernel=True)
        except Exception:
            target_session.kernel_id = None
            target_session.session_id = None
            outputs = _run_mount_once(use_saved_kernel=False)
        ok, free_gb = _extract_drive_ok_from_outputs(outputs)
        if ok:
            msg = f"✅ Google Drive 云盘已自动挂载 (/content/drive/MyDrive，可用空间 {free_gb} GB)！"
            log_fn(msg)
            return True, msg
    except Exception:
        pass
    return False, ""


def _try_mount_google_drive_native(target_session: SessionState, log_fn=None, interactive: bool = True) -> tuple[bool, str]:
    """
    自动挂载 Google Drive（支持永久凭据静默挂载 + 首次 127.0.0.1:53682 回环直连授权）：
    1. 优先使用已保存的 ~/.config/colab-cli/rclone_drive.conf（或自有 OAuth）零弹窗极速挂载；
    2. 次选静默检测 Colab 原生 DriveFS 是否已授权；
    3. 若均未就绪且 interactive=True，通过 rclone authorize + 本地 127.0.0.1:53682 回环接力完成一次授权后挂载。
    """
    if log_fn is None:
        log_fn = lambda msg: print(f"WAKE_LOG: {msg}", flush=True)

    if not getattr(target_session, "url", "") or not getattr(target_session, "token", "") or not getattr(target_session, "endpoint", ""):
        return False, "缺少实例连接参数"

    diag_warnings: list[str] = []

    def _emit_log(m: str):
        if m and m.startswith("⚠️"):
            diag_warnings.append(m)
        log_fn(m)

    _emit_log("📂 正在自动挂载 Google Drive 云盘...")

    saved_conf = _load_or_build_rclone_drive_conf()
    if saved_conf:
        try:
            ok, msg = _mount_rclone_conf_on_vm(target_session, saved_conf, log_fn=_emit_log)
            if ok:
                return True, msg
        except Exception as mount_err:
            _emit_log(f"⚠️ 已保存的云盘凭据挂载失败 ({mount_err})，尝试重新授权...")

    ok_silent, msg_silent = _try_mount_google_drive_dfs_silent(target_session, log_fn=_emit_log)
    if ok_silent:
        return True, msg_silent

    if interactive:
        try:
            conf_text = _authorize_rclone_drive_via_loopback(target_session, log_fn=_emit_log)
            if conf_text:
                ok_new, msg_new = _mount_rclone_conf_on_vm(target_session, conf_text, log_fn=_emit_log)
                if ok_new:
                    return True, msg_new
                if msg_new and msg_new not in diag_warnings:
                    diag_warnings.append(msg_new)
        except Exception as auth_err:
            warn = f"⚠️ Google Drive 授权挂载失败 ({auth_err})，本次回退使用实例本地高速磁盘"
            _emit_log(warn)
            return False, warn

    if diag_warnings:
        last_reason = diag_warnings[-1].lstrip("⚠️").strip()
        warn_msg = f"⚠️ Google Drive 挂载失败：{last_reason}（本次回退使用实例本地高速磁盘）"
    else:
        warn_msg = "⚠️ Google Drive 未完成授权挂载，本次回退使用实例本地高速磁盘"
    log_fn(warn_msg)
    return False, warn_msg


def cmd_wake(gpu_type: str, app_py_path: str):
    """
    无浏览器一键唤醒 Colab GPU 并自动部署 EasyColab 多模型服务端：
    1. 全量云端分配对账：遍历账号下全部云端 assignments（含未在本地登记的孤儿实例），优先复用同型号健康实例，
       并彻底释放异构/残留孤儿实例且等待配额归零，杜绝孤儿机器占满 G4/H100 单实例配额导致 503/412
    2. 等待容器 Jupyter 端点 (/api/kernels) TLS/HTTP 握手就绪，规避 SSLEOFError
    3. 上传本地最新 app.py 到 /content/app.py
    4. 在远端内核安装依赖并后台拉起 app.py，提取 https://xxxx.gradio.live 隧道链接返回给 Mac 客户端
    """
    if not _has_valid_token():
        print("WAKE_ERROR: 尚未授权登录 Google 账号，请先点击「🔑 绑定账号」", flush=True)
        return

    import getpass
    password = os.environ.pop("EASYCOLAB_ADMIN_PASSWORD", "")
    raw_idle_min = os.environ.get("EASYCOLAB_IDLE_TIMEOUT_MINUTES", "").strip()
    try:
        initial_idle_minutes = int(raw_idle_min) if raw_idle_min != "" else None
    except ValueError:
        initial_idle_minutes = None
    if not password and sys.stdin.isatty():
        password = getpass.getpass("Management password (24+ URL-safe characters): ")
    if not password:
        print("WAKE_ERROR: Set a management password before deploying", flush=True)
        return
    if not re.fullmatch(r"[A-Za-z0-9_-]{24,256}", password):
        print("WAKE_ERROR: Management password must contain 24-256 URL-safe ASCII characters (A-Z, a-z, 0-9, _, -)", flush=True)
        return

    try:
        session_name = "easycolab"
        requested_accel = _resolve_gpu_accel(gpu_type)
        print("WAKE_LOG: 🔍 正在检查账号下已有的 Colab 实例...", flush=True)
        local_sessions, assignments = _safe_sync_sessions()
        ep_to_local = {
            s.endpoint: s for s in local_sessions.values() if getattr(s, "endpoint", None)
        }

        preferred_local = (
            local_sessions.get(session_name)
            or local_sessions.get("aevix")
            or local_sessions.get("minimax")
            or (list(local_sessions.values())[0] if local_sessions else None)
        )
        if preferred_local and getattr(preferred_local, "name", None):
            session_name = preferred_local.name

        target_session: SessionState | None = None
        matching_assignments = [a for a in assignments if a.accelerator == requested_accel]
        other_assignments = [a for a in assignments if a.accelerator != requested_accel]
        dead_matching_eps: list[str] = []

        # 1) 优先在账号全部云端活跃分配中查找与目标 GPU 型号一致的健康实例（包含此前超时遗留但实际已创建成功的孤儿实例）
        for a in matching_assignments:
            existing_local = ep_to_local.get(a.endpoint)
            candidate = _session_from_listed_assignment(a, session_name=session_name, existing=existing_local)
            print(
                f"WAKE_LOG: ♻️ 正在检查已有实例 [{candidate.name}] ({a.accelerator.value}) 连通性...",
                flush=True,
            )
            if _wait_for_runtime_ready(candidate, timeout_s=18):
                target_session = candidate
                with _quiet_colab_cli():
                    state.store.add(target_session)
                break
            else:
                print(f"WAKE_LOG: ⚠️ 旧实例 ({a.endpoint[:18]}...) 已失效或正在销毁，准备清理...", flush=True)
                dead_matching_eps.append(a.endpoint)

        if target_session is not None:
            # 已复用目标型号实例：顺带释放重复同型号孤儿实例、云端异型孤儿实例及本地记录过的旧实例，防止双倍扣费
            extra_eps = list(dead_matching_eps) + [a.endpoint for a in other_assignments if a.endpoint]
            for a in matching_assignments:
                if a.endpoint != target_session.endpoint:
                    extra_eps.append(a.endpoint)
            for s in list(local_sessions.values()):
                if s.endpoint and s.endpoint != target_session.endpoint:
                    extra_eps.append(s.endpoint)
                if s.name != target_session.name:
                    with _quiet_colab_cli():
                        state.prune_session(s.name)
            if extra_eps:
                _unassign_endpoints_and_wait_quota_release(extra_eps, wait_s=5.0)
        else:
            # 2) 未找到可复用的目标型号实例：释放账号下占用的旧型号/失效孤儿实例并等待配额账本归零，再申请新机器
            release_eps = list(dead_matching_eps) + [a.endpoint for a in other_assignments if a.endpoint]
            for s in list(local_sessions.values()):
                if getattr(s, "endpoint", None):
                    release_eps.append(s.endpoint)
                with _quiet_colab_cli():
                    state.prune_session(s.name)

            if release_eps:
                old_labels = sorted({a.accelerator.value for a in other_assignments} | (
                    {requested_accel.value} if dead_matching_eps else set()
                ))
                label_str = " / ".join(old_labels) if old_labels else "旧实例"
                print(
                    f"WAKE_LOG: 🔄 当前已占用实例 [{label_str}]，正在彻底释放并等待配额就绪以切换为 [{requested_accel.value}]...",
                    flush=True,
                )
                _unassign_endpoints_and_wait_quota_release(release_eps, wait_s=8.0)

            target_session = _allocate_fresh_session(session_name, gpu_type)
            if not _wait_for_runtime_ready(target_session, timeout_s=50):
                print("WAKE_LOG: ⏳ 容器仍在初始化，继续尝试连接内核...", flush=True)

        print("WAKE_LOG: 正在上传最新多模型开源服务端代码 (app.py)...", flush=True)
        contents = ContentsClient(target_session)
        for up_attempt in range(4):
            try:
                contents.upload(app_py_path, "content/app.py")
                break
            except Exception as up_err:
                if up_attempt == 3:
                    raise up_err
                time.sleep(2.5)

        contents.upload(os.path.join(os.path.dirname(app_py_path), "runtime_auth.py"), "content/runtime_auth.py")
        drive_ok, _ = _try_mount_google_drive_native(target_session)
        if not drive_ok:
            rclone_conf_text = _load_or_build_rclone_drive_conf()
            if rclone_conf_text:
                tmp_rc_fd, tmp_rc_path = tempfile.mkstemp(prefix="easycolab_rc_", suffix=".conf")
                try:
                    with os.fdopen(tmp_rc_fd, "w", encoding="utf-8") as rcf:
                        rcf.write(rclone_conf_text)
                    os.chmod(tmp_rc_path, 0o600)
                    contents.upload(tmp_rc_path, "content/.easycolab_rclone.conf")
                except Exception:
                    pass
                finally:
                    if os.path.exists(tmp_rc_path):
                        try:
                            os.remove(tmp_rc_path)
                        except Exception:
                            pass

        print("WAKE_LOG: 正在云端配置 Google Drive 持久化、多模型引擎并启动隧道 (约需 40~90 秒)...", flush=True)
        boot_code = r"""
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
subprocess.run(["pkill", "-f", "python.*app\\.py"], check=False)
subprocess.run(["pkill", "-f", "llama-server"], check=False)
subprocess.run(["pkill", "-f", "nginx.*easycolab-auth-"], check=False)
subprocess.run(["pkill", "-f", "frpc_linux_amd64"], check=False)
time.sleep(1.5)
subprocess.run(["pkill", "-9", "-f", "python.*app\\.py"], check=False)
subprocess.run(["pkill", "-9", "-f", "nginx.*easycolab-auth-"], check=False)
time.sleep(0.5)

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
"""

        def _on_kid(kid):
            target_session.kernel_id = kid
            state.store.add(target_session)

        def _on_sid(sid):
            target_session.session_id = sid
            state.store.add(target_session)

        def _run_boot_on_runtime(use_saved_kernel: bool):
            rt = ColabRuntime(
                target_session.url,
                target_session.token,
                session_name=target_session.name,
                history=state.history,
                kernel_id=target_session.kernel_id if use_saved_kernel else None,
                session_id=target_session.session_id if use_saved_kernel else None,
                on_kernel_started=_on_kid,
                on_session_started=_on_sid,
            )
            try:
                # Each retry gets its own single-use file. The password never
                # enters the execute_request source or the streamed wake log.
                stage = ".easycolab-management-" + uuid.uuid4().hex
                with tempfile.TemporaryDirectory() as directory:
                    password_file = os.path.join(directory, "management")
                    with open(password_file, "w", encoding="ascii") as stream:
                        stream.write(password)
                    contents.upload(password_file, "content/" + stage)
                code = (
                    "ADMIN_STAGE = " + repr("/content/" + stage) + "\n"
                    + "INITIAL_IDLE_MINUTES = " + repr(initial_idle_minutes) + "\n"
                    + boot_code
                )
                return rt.execute_code(code, allow_stdin=False, timeout=300)
            finally:
                try:
                    rt.stop()
                except Exception:
                    pass

        try:
            outputs = _run_boot_on_runtime(use_saved_kernel=True)
        except Exception:
            target_session.kernel_id = None
            target_session.session_id = None
            outputs = _run_boot_on_runtime(use_saved_kernel=False)

        for out in outputs:
            if "text" in out:
                for line in out["text"].splitlines():
                    print(line, flush=True)
            elif out.get("output_type") == "error":
                print("WAKE_ERROR: " + out.get("evalue", "Execution error"), flush=True)

    except Exception as e:
        print(f"WAKE_ERROR: {str(e)}", flush=True)


class _ProxyAuthExpiredError(RuntimeError):
    """Runtime Proxy Token 已过期或失效 (HTTP 401/403)，需立即通过 list_assignments 刷新"""


def _session_token_ttl_seconds(s: SessionState) -> float:
    exp = getattr(s, "token_expires_at", None)
    if exp is None:
        return 3600.0
    try:
        if isinstance(exp, (int, float)):
            return float(exp) - time.time()
        if hasattr(exp, "timestamp"):
            return float(exp.timestamp()) - time.time()
        if isinstance(exp, str) and exp.strip():
            dt = datetime.fromisoformat(exp.strip().replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp() - time.time()
    except Exception:
        pass
    return 3600.0


def _sync_and_adopt_sessions():
    local_sessions, assignments = _safe_sync_sessions()
    ep_map = {a.endpoint: a for a in assignments}

    if not local_sessions and assignments:
        a0 = assignments[0]
        s_auto = SessionState(
            name="easycolab",
            token=a0.runtime_proxy_info.token,
            url=a0.runtime_proxy_info.url,
            endpoint=a0.endpoint,
            token_expires_at=a0.runtime_proxy_info.expires_at(),
            session_id=uuid.uuid4().hex,
            variant=Variant.GPU.value,
            accelerator=a0.accelerator.value,
            machine_shape=Shape.HIGH_RAM.name if a0.machine_shape == Shape.HIGH_RAM else Shape.STANDARD.name,
        )
        with _quiet_colab_cli():
            state.store.add(s_auto)
        local_sessions = {"easycolab": s_auto}

    for s in list(local_sessions.values()):
        changed = False
        if s.endpoint in ep_map:
            info_proxy = ep_map[s.endpoint].runtime_proxy_info
            if s.token != info_proxy.token or s.url != info_proxy.url:
                changed = True
            s.token = info_proxy.token
            s.url = info_proxy.url
            s.token_expires_at = info_proxy.expires_at()
        if not getattr(s, "session_id", None):
            s.session_id = uuid.uuid4().hex
            changed = True
        if changed:
            with _quiet_colab_cli():
                state.store.add(s)

    return local_sessions, assignments


def _touch_colab_tunnel_keepalive(endpoint: str) -> bool:
    if not endpoint:
        return False
    try:
        keepalive_url = f"{state.client.colab_domain.rstrip('/')}/tun/m/{endpoint}/keep-alive/"
        state.client._issue_request(
            keepalive_url,
            method="GET",
            headers={"X-Colab-Tunnel": "Google"},
        )
        return True
    except Exception:
        return False


def _resolve_or_start_remote_kernel(s: SessionState, timeout_s: float = 12.0) -> str:
    """
    通过 Colab 官方 Runtime Proxy 查询或启动远端 Jupyter 内核。
    严禁删除其他已有内核，避免误杀并发调试或子任务内核。
    """
    base_url = (s.url or "").rstrip("/")
    if not base_url or not s.token:
        raise RuntimeError("Session missing runtime proxy URL or token")

    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-Colab-Client-Agent": "vscode",
        "X-Colab-Runtime-Proxy-Token": s.token,
        "Authorization": f"Bearer {s.token}",
    }
    params = {"authuser": "0", "colab-runtime-proxy-token": s.token}

    r = requests.get(f"{base_url}/api/kernels", headers=headers, params=params, timeout=timeout_s)
    if r.status_code in (401, 403):
        raise _ProxyAuthExpiredError(f"Runtime proxy HTTP {r.status_code}")
    if r.status_code != 200:
        raise RuntimeError(f"GET /api/kernels returned HTTP {r.status_code}")

    kernels = r.json() if r.text else []
    active_kid = None
    if isinstance(kernels, list) and kernels:
        known_ids = [str(k.get("id")) for k in kernels if isinstance(k, dict) and k.get("id")]
        if known_ids:
            active_kid = s.kernel_id if (s.kernel_id in known_ids) else known_ids[0]

    if not active_kid:
        pr = requests.post(
            f"{base_url}/api/kernels",
            headers=headers,
            params=params,
            json={"name": "python3"},
            timeout=timeout_s,
        )
        if pr.status_code in (401, 403):
            raise _ProxyAuthExpiredError(f"POST /api/kernels HTTP {pr.status_code}")
        if pr.status_code not in (200, 201):
            raise RuntimeError(f"POST /api/kernels returned HTTP {pr.status_code}")
        pdata = pr.json() if pr.text else {}
        active_kid = str(pdata.get("id") or "")

    if not active_kid:
        raise RuntimeError("Unable to obtain remote Jupyter kernel_id")

    changed = False
    if s.kernel_id != active_kid:
        s.kernel_id = active_kid
        changed = True
    if not s.session_id:
        s.session_id = uuid.uuid4().hex
        changed = True
    if changed:
        with _quiet_colab_cli():
            state.store.add(s)
    return active_kid


def _open_colab_proxy_ws(s: SessionState, kernel_id: str, timeout_s: float = 15.0) -> websocket.WebSocket:
    """
    建立直连 Google Colab 官方外部 Runtime Proxy (*.prod.r.colab.dev) 的常驻 WebSocket 通道，
    显式携带 colab-runtime-proxy-token、token、authuser=0 查询参数与认证请求头，
    确保 Google 外部代理层始终观测到活跃 WebSocket 连接 (connections >= 1)。
    """
    base_url = (s.url or "").rstrip("/")
    if base_url.startswith("https://"):
        ws_base = "wss://" + base_url[len("https://"):]
    elif base_url.startswith("http://"):
        ws_base = "ws://" + base_url[len("http://"):]
    else:
        ws_base = "wss://" + base_url

    sid = s.session_id or uuid.uuid4().hex
    qs = urllib.parse.urlencode({
        "session_id": sid,
        "token": s.token,
        "colab-runtime-proxy-token": s.token,
        "authuser": "0",
    })
    ws_url = f"{ws_base}/api/kernels/{kernel_id}/channels?{qs}"
    headers = [
        f"X-Colab-Runtime-Proxy-Token: {s.token}",
        f"Authorization: Bearer {s.token}",
        "X-Colab-Client-Agent: vscode",
        "User-Agent: EasyColab/2.0",
    ]
    return websocket.create_connection(
        ws_url,
        timeout=timeout_s,
        origin=base_url,
        header=headers,
        enable_multithread=True,
    )


def _drain_proxy_ws_frames(ws: websocket.WebSocket, wait_s: float = 1.0, stop_on_msg_id: str = "") -> bool:
    """排空服务端下发的 Jupyter 消息与控制帧（自动回复 Ping -> Pong，遇到 Close 或等待 execute_reply 超时返回 False）"""
    deadline = time.time() + max(0.05, wait_s)
    while True:
        rem = deadline - time.time()
        if rem <= 0:
            return not bool(stop_on_msg_id)
        try:
            ws.settimeout(min(rem, 1.0))
            opcode, frame = ws.recv_data(control_frame=True)
            if opcode == ABNF.OPCODE_CLOSE:
                return False
            if stop_on_msg_id and opcode == ABNF.OPCODE_TEXT and frame:
                raw_txt = frame.decode("utf-8", errors="replace") if isinstance(frame, (bytes, bytearray)) else str(frame)
                if stop_on_msg_id in raw_txt and '"execute_reply"' in raw_txt:
                    return True
        except websocket.WebSocketTimeoutException:
            if time.time() >= deadline:
                return not bool(stop_on_msg_id)
            continue
        except Exception:
            return False


def _send_proxy_ws_heartbeat(ws: websocket.WebSocket, session_id: str, touch_client_hb: bool = False) -> bool:
    """在已打开的外部 Runtime Proxy WebSocket 上发送 Ping 与 Jupyter execute_request，刷新代理与内核活跃度"""
    msg_id = uuid.uuid4().hex
    hb_file = "/tmp/.easycolab_client_hb" if touch_client_hb else "/tmp/.easycolab_proxy_hb"
    code = f"import pathlib; pathlib.Path('{hb_file}').touch(); _easycolab_hb = 1"
    msg = {
        "channel": "shell",
        "header": {
            "msg_id": msg_id,
            "username": "easycolab",
            "session": session_id,
            "date": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "msg_type": "execute_request",
            "version": "5.3",
        },
        "parent_header": {},
        "metadata": {},
        "content": {
            "code": code,
            "silent": False,
            "store_history": False,
            "user_expressions": {},
            "allow_stdin": False,
            "stop_on_error": False,
        },
    }
    try:
        ws.settimeout(10.0)
        ws.ping("easycolab")
        ws.send(json.dumps(msg))
        return _drain_proxy_ws_frames(ws, wait_s=2.0, stop_on_msg_id=msg_id)
    except Exception:
        return False


def cmd_keepalive():
    """
    单次向活跃的 Colab Headless 实例发送官方 Runtime Proxy 探活与轻量 Jupyter 内核脉冲（兼容 CLI / Windows / Linux 调用）。
    macOS 客户端优先使用长连接常驻子进程 keepalive_daemon。
    """
    if not _has_valid_token():
        print(json.dumps({"ok": True, "logged_in": False}))
        return

    try:
        local_sessions, _ = _sync_and_adopt_sessions()
        touched = 0
        warnings = []

        for s in list(local_sessions.values()):
            _touch_colab_tunnel_keepalive(s.endpoint)
            if not s.url or not s.token:
                continue

            ws = None
            try:
                active_kid = _resolve_or_start_remote_kernel(s, timeout_s=12.0)
                ws = _open_colab_proxy_ws(s, active_kid, timeout_s=15.0)
                if _send_proxy_ws_heartbeat(ws, s.session_id or uuid.uuid4().hex, touch_client_hb=False):
                    touched += 1
                else:
                    warnings.append(f"{s.name}: heartbeat closed")
            except Exception as touch_err:
                warnings.append(f"{s.name}: {touch_err}")
            finally:
                if ws is not None:
                    try:
                        ws.close(timeout=1)
                    except Exception:
                        pass

        info = state.client.get_consumption_user_info()
        payload = {
            "ok": True,
            "logged_in": True,
            "touched_kernels": touched,
            "paid_balance": round(float(info.paid_compute_units_balance), 2),
            "burn_rate_hourly": round(float(info.consumption_rate_hourly), 2),
            "active_assignments": int(info.assignments_count),
        }
        if warnings:
            payload["warning"] = "; ".join(warnings)
        print(json.dumps(payload))
    except Exception as e:
        print(json.dumps({"ok": False, "logged_in": True, "error": str(e)}))


def cmd_keepalive_daemon():
    """
    macOS 原生客户端专属常驻保活守护进程：
    - 始终保持一条直连 Google Colab 官方外部 Runtime Proxy (wss://*.prod.r.colab.dev/api/kernels/<id>/channels)
      的真实 WebSocket 长连接，使代理层与 Jupyter 内核的 connections 持续 >= 1（杜绝无浏览器模式下 ~20 分钟孤儿实例强杀）；
    - 每 25 秒在长连接上发送一次 WebSocket Ping + Jupyter execute_request 脉冲；
    - 每 45 秒调用 /tun/m/<endpoint>/keep-alive/ 并拉取实时 CU 余额/速率，通过 KEEPALIVE_JSON: 行流式推送给客户端；
    - 在代理 Token 临近过期 (<10 分钟) 或连接断开时自动刷新 runtimeProxyInfo 并无缝重连；
    - 监听父进程 stdin 管道 EOF 与进程生命周期：一旦 EasyColab.app 断开实例或退出，立即关闭 WebSocket 并零残留退出。
    """
    stop_event = threading.Event()
    initial_ppid = os.getppid()

    def _handle_sig(_signum, _frame):
        stop_event.set()

    for sig_name in ("SIGTERM", "SIGINT"):
        sig_obj = getattr(signal, sig_name, None)
        if sig_obj is not None:
            try:
                signal.signal(sig_obj, _handle_sig)
            except Exception:
                pass

    if not sys.stdin.isatty():
        def _watch_stdin_eof():
            try:
                while not stop_event.is_set():
                    data = sys.stdin.read(1)
                    if data == "":
                        stop_event.set()
                        break
            except Exception:
                stop_event.set()

        threading.Thread(target=_watch_stdin_eof, daemon=True).start()

    def _emit(obj: dict):
        try:
            print("KEEPALIVE_JSON:" + json.dumps(obj, ensure_ascii=False), flush=True)
        except Exception:
            stop_event.set()

    if not _has_valid_token():
        _emit({"ok": True, "logged_in": False, "ws_connected": False})
        return

    ws_map: dict[str, tuple[websocket.WebSocket, str, str]] = {}  # endpoint -> (ws, url, token)

    def _close_ws(ep: str):
        entry = ws_map.pop(ep, None)
        if entry is not None:
            try:
                entry[0].close(timeout=1)
            except Exception:
                pass

    def _close_all_ws():
        for ep in list(ws_map.keys()):
            _close_ws(ep)

    last_sync_ts = 0.0
    last_hb_ts = 0.0
    last_usage_ts = 0.0
    force_resync = True
    local_sessions: dict[str, SessionState] = {}

    try:
        while not stop_event.is_set():
            if os.name != "nt" and os.getppid() != initial_ppid:
                stop_event.set()
                break

            now = time.time()
            min_ttl = min((_session_token_ttl_seconds(s) for s in local_sessions.values()), default=3600.0)
            sync_cooldown = (now - last_sync_ts) >= 60.0
            if force_resync or (now - last_sync_ts) >= 480.0 or (min_ttl < 600.0 and sync_cooldown):
                try:
                    local_sessions, _ = _sync_and_adopt_sessions()
                    last_sync_ts = time.time()
                    force_resync = False
                    active_eps = {s.endpoint for s in local_sessions.values() if s.endpoint}
                    for stale_ep in list(ws_map.keys()):
                        if stale_ep not in active_eps:
                            _close_ws(stale_ep)
                except Exception as sync_err:
                    _emit({"ok": False, "logged_in": True, "ws_connected": bool(ws_map), "warning": f"sync: {sync_err}"})

            if not local_sessions:
                if (now - last_usage_ts) >= 30.0:
                    try:
                        info = state.client.get_consumption_user_info()
                        last_usage_ts = time.time()
                        _emit({
                            "ok": True,
                            "logged_in": True,
                            "ws_connected": False,
                            "paid_balance": round(float(info.paid_compute_units_balance), 2),
                            "burn_rate_hourly": round(float(info.consumption_rate_hourly), 2),
                            "active_assignments": int(info.assignments_count),
                        })
                    except Exception:
                        pass
                stop_event.wait(6.0)
                force_resync = True
                continue

            # 确保每个活跃会话都持有常驻外部 Runtime Proxy WebSocket
            need_hb = (time.time() - last_hb_ts) >= 25.0
            any_ws_ok = False
            last_warn = ""

            for s in list(local_sessions.values()):
                if stop_event.is_set():
                    break
                ep = s.endpoint or s.name
                existing = ws_map.get(ep)
                if existing is not None:
                    old_ws, old_url, old_tok = existing
                    if not getattr(old_ws, "connected", False) or old_url != s.url or old_tok != s.token:
                        _close_ws(ep)
                        existing = None

                if existing is None:
                    try:
                        kid = _resolve_or_start_remote_kernel(s, timeout_s=12.0)
                        new_ws = _open_colab_proxy_ws(s, kid, timeout_s=15.0)
                        if _send_proxy_ws_heartbeat(new_ws, s.session_id or uuid.uuid4().hex, touch_client_hb=False):
                            ws_map[ep] = (new_ws, s.url, s.token)
                            any_ws_ok = True
                            last_hb_ts = time.time()
                        else:
                            try:
                                new_ws.close(timeout=1)
                            except Exception:
                                pass
                            force_resync = True
                    except _ProxyAuthExpiredError as auth_err:
                        last_warn = str(auth_err)
                        force_resync = True
                    except Exception as conn_err:
                        last_warn = str(conn_err)
                        force_resync = True
                else:
                    cur_ws = existing[0]
                    if need_hb:
                        if _send_proxy_ws_heartbeat(cur_ws, s.session_id or uuid.uuid4().hex, touch_client_hb=False):
                            any_ws_ok = True
                        else:
                            _close_ws(ep)
                            force_resync = True
                            last_warn = "ws heartbeat lost, reconnecting"
                    else:
                        if _drain_proxy_ws_frames(cur_ws, wait_s=1.0):
                            any_ws_ok = True
                        else:
                            _close_ws(ep)
                            force_resync = True
                            last_warn = "ws closed by peer, reconnecting"

            if need_hb and any_ws_ok:
                last_hb_ts = time.time()

            now2 = time.time()
            if (now2 - last_usage_ts) >= 45.0 or (last_usage_ts == 0.0):
                for s in list(local_sessions.values()):
                    _touch_colab_tunnel_keepalive(s.endpoint)
                try:
                    info = state.client.get_consumption_user_info()
                    last_usage_ts = now2
                    payload = {
                        "ok": True,
                        "logged_in": True,
                        "ws_connected": any_ws_ok,
                        "paid_balance": round(float(info.paid_compute_units_balance), 2),
                        "burn_rate_hourly": round(float(info.consumption_rate_hourly), 2),
                        "active_assignments": int(info.assignments_count),
                    }
                    if last_warn:
                        payload["warning"] = last_warn
                    _emit(payload)
                except Exception as usage_err:
                    last_usage_ts = now2
                    _emit({"ok": False, "logged_in": True, "ws_connected": any_ws_ok, "warning": str(usage_err)})

            if not any_ws_ok and not stop_event.is_set():
                stop_event.wait(3.0)
            elif need_hb and not stop_event.is_set():
                stop_event.wait(1.0)
    finally:
        _close_all_ws()


def cmd_mount_drive():
    """在线为当前运行中的 Colab 实例自动挂载 Google Drive（无需重启服务），并触发本地模型权重后台同步至云盘。"""
    if not _has_valid_token():
        print(json.dumps({"ok": False, "mounted": False, "error": "尚未绑定 Google 账号，请先完成授权登录"}))
        return

    try:
        local_sessions, _ = _sync_and_adopt_sessions()
        if not local_sessions:
            print(json.dumps({"ok": False, "mounted": False, "error": "当前账号下未检测到运行中的 Colab 实例"}))
            return

        target_session = local_sessions.get("easycolab") or next(iter(local_sessions.values()))
        diag_logs: list[str] = []

        def _mount_log(m: str):
            diag_logs.append(m)
            print(m, file=sys.stderr, flush=True)

        ok, msg = _try_mount_google_drive_native(
            target_session,
            log_fn=_mount_log,
        )
        if ok:
            sync_code = r"""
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
"""
            try:
                _exec_isolated_vm_code(target_session, sync_code, timeout=25)
            except Exception:
                pass
        print(json.dumps({"ok": ok, "mounted": ok, "message": msg, "logs": diag_logs}, ensure_ascii=False))
    except Exception as e:
        print(json.dumps({"ok": False, "mounted": False, "error": str(e)}, ensure_ascii=False))


def main(argv=None):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("auth_status")
    sub.add_parser("auth_url")
    sub.add_parser("auth_logout")

    p_code = sub.add_parser("auth_code")
    p_code.add_argument("code", type=str)

    p_wake = sub.add_parser("wake")
    p_wake.add_argument("--gpu", type=str, default="G4")
    p_wake.add_argument(
        "--app-py",
        type=str,
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.py"),
    )

    sub.add_parser("mount_drive")
    sub.add_parser("keepalive")
    sub.add_parser("keepalive_daemon")
    sub.add_parser("stop_all")

    args = parser.parse_args(argv)
    if args.cmd == "auth_status":
        cmd_auth_status()
    elif args.cmd == "auth_url":
        cmd_auth_url()
    elif args.cmd == "auth_logout":
        cmd_auth_logout()
    elif args.cmd == "auth_code":
        cmd_auth_code(args.code)
    elif args.cmd == "wake":
        cmd_wake(args.gpu, args.app_py)
    elif args.cmd == "mount_drive":
        cmd_mount_drive()
    elif args.cmd == "keepalive":
        cmd_keepalive()
    elif args.cmd == "keepalive_daemon":
        cmd_keepalive_daemon()
    elif args.cmd == "stop_all":
        cmd_stop_all()


def run_cli(argv=None):
    """供独立 CLI 或打包后的 Windows exe (--bridge-cli) 子进程模式统一调用"""
    exit_code = 0
    try:
        main(argv)
    except SystemExit as se:
        exit_code = se.code if isinstance(se.code, int) else (0 if se.code is None else 1)
    except KeyboardInterrupt:
        exit_code = 130
    except BaseException:
        import traceback
        traceback.print_exc(file=sys.stderr)
        exit_code = 1
    finally:
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(exit_code)


if __name__ == "__main__":
    run_cli()
