import ast
import base64
import contextlib
import io
import json
import os
import shutil
import struct
import subprocess
import tempfile
import threading
import time
import types
import unittest
import uuid
from contextlib import redirect_stdout
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

import colab_bridge

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_PY_PATH = os.path.join(REPO_ROOT, "app.py")


def _load_app_drive_helpers(tmp_root: str):
    with open(APP_PY_PATH, "r", encoding="utf-8") as f:
        tree = ast.parse(f.read(), filename=APP_PY_PATH)

    wanted_funcs = {
        "_is_drive_mounted_live",
        "_has_rclone_drive_remote",
        "_refresh_drive_mount_state",
        "_flush_drive_file",
        "_persist_generated_output_to_drive",
        "_stream_file_to_drive_zero_cache",
        "_copy_from_drive_fast",
        "_trigger_bg_file_status_refresh",
        "_get_cached_model_files_status",
    }
    selected = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in wanted_funcs:
            selected.append(node)

    mod = ast.Module(body=selected, type_ignores=[])
    ast.fix_missing_locations(mod)

    ns: Dict[str, Any] = {
        "os": os,
        "shutil": shutil,
        "subprocess": subprocess,
        "threading": threading,
        "contextlib": contextlib,
        "time": time,
        "Any": Any,
        "Dict": Dict,
        "Tuple": Tuple,
        "DRIVE_MOUNTED": False,
        "MODEL_BASE_ROOT": os.path.join(tmp_root, "models"),
        "DEFAULT_OUTPUT_DIR": os.path.join(tmp_root, "outputs"),
        "_RCLONE_DRIVE_PROBE_CACHE": {"mtime": -1.0, "ts": 0.0, "ok": False},
        "_TELEMETRY_LOCK": threading.Lock(),
        "_CACHED_FILE_STATUS_MAP": {},
        "_FILE_STATUS_REFRESHING": set(),
        "MODEL_DOWNLOAD_STATE": {"is_downloading": False, "is_loading_vram": False},
    }
    exec(compile(mod, APP_PY_PATH, "exec"), ns)
    return ns


class ColabBridgeDriveMountTest(unittest.TestCase):
    def test_build_rclone_conf_rejects_public_adc_without_quota_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            tok_file = os.path.join(tmp, "token.json")
            adc_payload = {
                "token": "ya29.test",
                "refresh_token": "1//refresh",
                "token_uri": "https://oauth2.googleapis.com/token",
                "client_id": "764086051850-6qr4p6gpi6hn506pt8ejuq83di341hur.apps.googleusercontent.com",
                "client_secret": "d-secret",
                "scopes": list(colab_bridge.PUBLIC_SCOPES),
                "expiry": "2099-01-01T00:00:00Z",
            }
            with open(tok_file, "w", encoding="utf-8") as f:
                json.dump(adc_payload, f)

            self.assertEqual(colab_bridge._build_rclone_drive_conf(tok_file), "")

            custom_payload = {
                **adc_payload,
                "client_id": "1234567890-customapp.apps.googleusercontent.com",
            }
            with open(tok_file, "w", encoding="utf-8") as f:
                json.dump(custom_payload, f)

            conf = colab_bridge._build_rclone_drive_conf(tok_file)
            self.assertIn("[easycolab_gdrive]", conf)
            self.assertIn("1234567890-customapp.apps.googleusercontent.com", conf)


class AppDrivePersistenceHelpersTest(unittest.TestCase):
    def test_is_drive_mounted_live_distinguishes_mount_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns = _load_app_drive_helpers(tmp)

            def fake_isdir(p):
                return p == "/content/drive/MyDrive"

            def fake_exists(p):
                return p in ("/content", "/content/drive/MyDrive")

            # Same st_dev -> unmounted local overlay directory -> False
            with (
                mock.patch("os.path.isdir", side_effect=fake_isdir),
                mock.patch("os.path.exists", side_effect=fake_exists),
                mock.patch("os.stat", side_effect=lambda p: types.SimpleNamespace(st_dev=100)),
            ):
                self.assertFalse(ns["_is_drive_mounted_live"]())

            # Different st_dev -> real FUSE DriveFS mount -> True
            def fake_stat_mounted(p):
                return types.SimpleNamespace(st_dev=200 if p == "/content/drive/MyDrive" else 100)

            with (
                mock.patch("os.path.isdir", side_effect=fake_isdir),
                mock.patch("os.path.exists", side_effect=fake_exists),
                mock.patch("os.stat", side_effect=fake_stat_mounted),
            ):
                self.assertTrue(ns["_is_drive_mounted_live"]())

    def test_rclone_remote_rejects_broken_adc_client_and_syncs_when_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns = _load_app_drive_helpers(tmp)
            rc_file = os.path.join(tmp, "rclone.conf")
            with open(rc_file, "w", encoding="utf-8") as f:
                f.write("[easycolab_gdrive]\ntype = drive\nclient_id = 764086051850-abc.apps.googleusercontent.com\n")

            with (
                mock.patch("os.path.expanduser", return_value=rc_file),
                mock.patch("shutil.which", return_value="/usr/local/bin/rclone"),
            ):
                self.assertFalse(ns["_has_rclone_drive_remote"]())

            # Write a custom OAuth client config and verify rclone probe + output copy
            with open(rc_file, "w", encoding="utf-8") as f:
                f.write("[easycolab_gdrive]\ntype = drive\nclient_id = 998877-custom.apps.googleusercontent.com\n")

            local_img = os.path.join(tmp, "outputs", "sample.png")
            os.makedirs(os.path.dirname(local_img), exist_ok=True)
            with open(local_img, "wb") as wf:
                wf.write(b"PNGDATA" * 100)

            ran_cmds = []

            def fake_run(cmd, **kwargs):
                ran_cmds.append(cmd)
                return types.SimpleNamespace(returncode=0, stdout="{}", stderr="")

            with (
                mock.patch("os.path.expanduser", return_value=rc_file),
                mock.patch("shutil.which", return_value="/usr/local/bin/rclone"),
                mock.patch("subprocess.run", side_effect=fake_run),
                mock.patch.dict(ns, {"_is_drive_mounted_live": lambda: False}),
            ):
                self.assertTrue(ns["_has_rclone_drive_remote"]())
                saved = ns["_persist_generated_output_to_drive"](local_img)
                self.assertEqual(saved, local_img)

            self.assertTrue(
                any(
                    cmd[:2] == ["rclone", "copy"]
                    and "easycolab_gdrive:EasyColab_Drive/EasyColab_Outputs" in cmd
                    for cmd in ran_cmds
                )
            )

    def test_refresh_drive_mount_state_upgrades_output_dir_and_flushes(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns = _load_app_drive_helpers(tmp)
            fake_drive_outputs = os.path.join(tmp, "mounted_drive_outputs")
            local_video = os.path.join(tmp, "outputs", "clip.mp4")
            os.makedirs(os.path.dirname(local_video), exist_ok=True)
            with open(local_video, "wb") as wf:
                wf.write(b"MP4DATA" * 128)

            flushed = []
            with (
                mock.patch.dict(ns, {"_is_drive_mounted_live": lambda: True}),
                mock.patch("os.makedirs"),
            ):
                self.assertTrue(ns["_refresh_drive_mount_state"]())
                self.assertEqual(ns["DEFAULT_OUTPUT_DIR"], "/content/drive/MyDrive/EasyColab_Outputs")
                self.assertEqual(ns["MODEL_BASE_ROOT"], "/content/drive/MyDrive/EasyColab_Models")

            drive_file = os.path.join(fake_drive_outputs, "clip.mp4")
            os.makedirs(fake_drive_outputs, exist_ok=True)
            shutil.copy2(local_video, drive_file)
            with mock.patch("os.fsync", side_effect=lambda fd: flushed.append(fd)):
                ns["_flush_drive_file"](drive_file)
            self.assertEqual(len(flushed), 1)

    def test_stream_file_to_drive_zero_cache_and_copy_from_drive_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns = _load_app_drive_helpers(tmp)
            rc_file = os.path.join(tmp, "rclone.conf")
            with open(rc_file, "w", encoding="utf-8") as f:
                f.write("[easycolab_gdrive]\ntype = drive\nscope = drive\ntoken = {\"access_token\":\"a\",\"refresh_token\":\"r\"}\n")

            local_shard = os.path.join(tmp, "local.safetensors")
            with open(local_shard, "wb") as wf:
                wf.write(b"SHARDBYTES" * 10)

            drive_dst = "/content/drive/MyDrive/EasyColab_Models/MiniMaxAI/MiniMax-H3/model-00001.safetensors"
            nvme_dst = os.path.join(tmp, "nvme", "model-00001.safetensors")
            ran_cmds = []

            def fake_run(cmd, **kwargs):
                ran_cmds.append(cmd)
                # Populate staging dst when rclone copyto downloads from Drive -> NVMe
                if len(cmd) >= 4 and cmd[:2] == ["rclone", "copyto"] and cmd[2].startswith("easycolab_gdrive:"):
                    os.makedirs(os.path.dirname(cmd[3]), exist_ok=True)
                    with open(cmd[3], "wb") as out_f:
                        out_f.write(b"DOWNLOADED_SHARD")
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")

            with (
                mock.patch("os.path.expanduser", return_value=rc_file),
                mock.patch("shutil.which", return_value="/usr/local/bin/rclone"),
                mock.patch("subprocess.run", side_effect=fake_run),
            ):
                # 1. Zero-cache upload must use `rclone copyto` + `--drive-chunk-size 128M` without `--tpslimit` or `--vfs-cache-mode`
                ns["_stream_file_to_drive_zero_cache"](local_shard, drive_dst)
                self.assertEqual(len(ran_cmds), 1)
                up_cmd = ran_cmds[0]
                self.assertEqual(up_cmd[:3], ["rclone", "copyto", local_shard])
                self.assertIn("easycolab_gdrive:EasyColab_Models/MiniMaxAI/MiniMax-H3/model-00001.safetensors", up_cmd)
                self.assertIn("--drive-chunk-size", up_cmd)
                self.assertIn("128M", up_cmd)
                self.assertNotIn("--tpslimit", up_cmd)
                self.assertNotIn("--vfs-cache-mode", up_cmd)

                # 2. Fast pull from Drive to local NVMe must bypass FUSE via `rclone copyto easycolab_gdrive:...`
                ns["_copy_from_drive_fast"](drive_dst, nvme_dst, streams=4)
                self.assertEqual(len(ran_cmds), 2)
                dl_cmd = ran_cmds[1]
                self.assertEqual(
                    dl_cmd[:3],
                    ["rclone", "copyto", "easycolab_gdrive:EasyColab_Models/MiniMaxAI/MiniMax-H3/model-00001.safetensors"],
                )
                self.assertTrue(os.path.exists(nvme_dst))
                with open(nvme_dst, "rb") as rf:
                    self.assertEqual(rf.read(), b"DOWNLOADED_SHARD")

            # 3. Fallback to sequential copy when rclone binary is absent
            fallback_dst = os.path.join(tmp, "fallback.safetensors")
            with mock.patch("shutil.which", return_value=None):
                ns["_copy_from_drive_fast"](local_shard, fallback_dst, streams=4)
            with open(fallback_dst, "rb") as rf:
                self.assertEqual(rf.read(), b"SHARDBYTES" * 10)

    def test_get_cached_model_files_status_returns_stale_nonblocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns = _load_app_drive_helpers(tmp)
            stale_payload = {"selected_model_id": "minimax_h3", "downloaded_count": 29, "total_count": 29}
            ns["_CACHED_FILE_STATUS_MAP"]["minimax_h3"] = (time.time() - 60.0, stale_payload)

            gate = threading.Event()
            refreshed = threading.Event()

            def slow_check(model_id):
                gate.wait(timeout=2.0)
                refreshed.set()
                return {"selected_model_id": model_id, "downloaded_count": 30, "total_count": 30}

            ns["check_model_files_status"] = slow_check

            t0 = time.monotonic()
            res = ns["_get_cached_model_files_status"]("minimax_h3")
            dt = time.monotonic() - t0
            self.assertLess(dt, 0.25)
            self.assertEqual(res["downloaded_count"], 29)
            gate.set()
            self.assertTrue(refreshed.wait(timeout=2.0))

    def test_colab_bridge_never_calls_os_rmdir_on_drive(self):
        bridge_path = os.path.join(REPO_ROOT, "colab_bridge.py")
        with open(bridge_path, "r", encoding="utf-8") as f:
            src = f.read()
        self.assertNotIn("os.rmdir", src)


class NativeDriveFSMountTest(unittest.TestCase):
    def test_parse_colab_xssi_json_strips_prefix(self):
        parsed = colab_bridge._parse_colab_xssi_json(")]}'\n{\"token\": \"abc\", \"success\": true}")
        self.assertEqual(parsed, {"token": "abc", "success": True})

    def test_extract_rclone_authorize_token_json_formats(self):
        raw_log = (
            "Paste the following into your remote machine --->\n"
            '{"access_token":"ya29.raw","token_type":"Bearer","refresh_token":"1//ref_raw"}\n'
            "<---End paste\n"
        )
        extracted_raw = colab_bridge._extract_rclone_authorize_token_json(raw_log)
        self.assertEqual(
            json.loads(extracted_raw),
            {"access_token": "ya29.raw", "token_type": "Bearer", "refresh_token": "1//ref_raw"},
        )

        outer_payload = json.dumps({
            "token": json.dumps({
                "access_token": "ya29.b64",
                "token_type": "Bearer",
                "refresh_token": "1//ref_b64",
            }),
            "type": "drive",
        }).encode("utf-8")
        b64_blob = base64.b64encode(outer_payload).decode("ascii")
        b64_log = f"Paste the following into your remote machine --->\n{b64_blob[:24]}\n{b64_blob[24:]}\n<---End paste\n"
        extracted_b64 = colab_bridge._extract_rclone_authorize_token_json(b64_log)
        self.assertEqual(
            json.loads(extracted_b64),
            {"access_token": "ya29.b64", "token_type": "Bearer", "refresh_token": "1//ref_b64"},
        )
        self.assertEqual(colab_bridge._extract_rclone_authorize_token_json("no markers"), "")

    def test_try_mount_google_drive_native_saved_silent_and_loopback_flows(self):
        from colab_cli.state import SessionState

        sess = SessionState(
            name="easycolab",
            token="tok_proxy",
            url="https://8080-gpu-test.prod.r.colab.dev",
            endpoint="m-s-test",
            kernel_id="kid-1",
            session_id="sid-1",
        )

        with tempfile.TemporaryDirectory() as tmp:
            rc_conf_path = os.path.join(tmp, "rclone_drive.conf")

            # Case 1: saved RCLONE_DRIVE_CONF_PATH exists -> mounts silently without browser or DFS hook
            with open(rc_conf_path, "w", encoding="utf-8") as wf:
                wf.write('[easycolab_gdrive]\ntype = drive\nscope = drive\ntoken = {"access_token":"a","refresh_token":"r"}\n')

            with mock.patch.object(colab_bridge, "RCLONE_DRIVE_CONF_PATH", rc_conf_path), \
                 mock.patch("colab_bridge._mount_rclone_conf_on_vm", return_value=(True, "✅ 已挂载 (1985.4 GB)")) as m_mount, \
                 mock.patch("colab_bridge._try_mount_google_drive_dfs_silent") as m_dfs, \
                 mock.patch("colab_bridge._authorize_rclone_drive_via_loopback") as m_loop, \
                 mock.patch("colab_bridge._open_url_in_system_browser") as m_open:
                ok1, msg1 = colab_bridge._try_mount_google_drive_native(sess, log_fn=lambda _: None)
            self.assertTrue(ok1)
            self.assertIn("1985.4 GB", msg1)
            m_mount.assert_called_once()
            m_dfs.assert_not_called()
            m_loop.assert_not_called()
            m_open.assert_not_called()

            os.remove(rc_conf_path)

            # Case 2: no saved rclone conf, silent dfs_ephemeral dryrun=true already succeeds -> mounts without browser
            dryrun_responses = [{"success": True}]
            dry_idx = {"i": 0}
            prop_posts = []
            sent_replies = []
            runtime_kwargs = []

            class FakeAuthSess:
                def request(self, method, url, params=None, headers=None, files=None, timeout=None):
                    if method == "GET":
                        return types.SimpleNamespace(status_code=200, text=")]}'\n{\"token\": \"xsrf_tok\"}")
                    if params and params.get("dryrun") == "true":
                        idx = min(dry_idx["i"], len(dryrun_responses) - 1)
                        dry_idx["i"] += 1
                        return types.SimpleNamespace(status_code=200, text=")]}'\n" + json.dumps(dryrun_responses[idx]))
                    prop_posts.append((url, params, headers))
                    return types.SimpleNamespace(status_code=200, text=")]}'\n{\"success\": true}")

            class FakeSession:
                def msg(self, msg_type, content):
                    return {"header": {"msg_id": "1"}, "msg_type": msg_type, "content": content}

            class FakeWSClient:
                session = FakeSession()
                stdin_channel = mock.MagicMock(send=lambda m: sent_replies.append(m))

            class FakeRuntime:
                def __init__(self, *args, **kwargs):
                    runtime_kwargs.append(kwargs)
                    self.colab_request_hook = None

                def execute_code(self, code, **kwargs):
                    self.colab_request_hook(
                        {
                            "header": {"msg_id": "req1"},
                            "metadata": {"colab_msg_id": "colab_m1"},
                            "content": {"request": {"authType": "dfs_ephemeral"}},
                        },
                        FakeWSClient(),
                    )
                    if sent_replies and "error" not in sent_replies[-1]["content"]["value"]:
                        return [{"text": "EASYCOLAB_DRIVE_OK:1985.4\n"}]
                    return [{"text": "EASYCOLAB_DRIVE_FAIL:unauthorized\n"}]

                def stop(self, *args, **kwargs):
                    pass

            with mock.patch.object(colab_bridge, "RCLONE_DRIVE_CONF_PATH", rc_conf_path), \
                 mock.patch("colab_bridge._build_rclone_drive_conf", return_value=""), \
                 mock.patch("colab_bridge.ColabRuntime", side_effect=FakeRuntime), \
                 mock.patch("colab_bridge._headless_get_authorized_session", return_value=FakeAuthSess()), \
                 mock.patch("colab_bridge._authorize_rclone_drive_via_loopback") as m_loop2, \
                 mock.patch("colab_bridge._open_url_in_system_browser") as m_open2:
                ok2, msg2 = colab_bridge._try_mount_google_drive_native(sess, log_fn=lambda _: None)

            self.assertTrue(ok2)
            self.assertIn("1985.4 GB", msg2)
            self.assertEqual(len(prop_posts), 1)
            self.assertEqual(prop_posts[0][1]["dryrun"], "false")
            self.assertNotEqual(runtime_kwargs[0].get("session_id"), sess.session_id)
            m_loop2.assert_not_called()
            m_open2.assert_not_called()

            # Case 3: dfs_ephemeral dryrun returns false & no saved conf -> uses rclone 127.0.0.1:53682 loopback (never ephem URL), saves conf & mounts
            class AuthFalseSess(FakeAuthSess):
                def request(self, method, url, params=None, headers=None, files=None, timeout=None):
                    if method == "GET":
                        return types.SimpleNamespace(status_code=200, text=")]}'\n{\"token\": \"xsrf_tok\"}")
                    return types.SimpleNamespace(
                        status_code=200,
                        text=")]}'\n" + json.dumps({
                            "success": False,
                            "unauthorized_redirect_uri": "https://accounts.google.com/ephem-should-not-open",
                        }),
                    )

            opened_urls = []
            vm_scripts = []

            def fake_exec_isolated(target_session, code, timeout=90):
                vm_scripts.append(code)
                if "rclone authorize" in code and "EASYCOLAB_RC_AUTH_URL:" in code:
                    return [{"text": "EASYCOLAB_RC_AUTH_URL:https://accounts.google.com/o/oauth2/auth?client_id=test_rc\n"}]
                if "CALLBACK_PATH" in code:
                    return [{
                        "text": (
                            "EASYCOLAB_RC_LOG_BEGIN\n"
                            "Paste the following into your remote machine --->\n"
                            '{"access_token":"ya29.loop","token_type":"Bearer","refresh_token":"1//ref_loop"}\n'
                            "<---End paste\n"
                            "EASYCOLAB_RC_LOG_END\n"
                        )
                    }]
                return [{"text": "EASYCOLAB_DRIVE_OK:1999.0\n"}]

            class FakeHTTPServer:
                allow_reuse_address = True

                def __init__(self, addr, handler_cls):
                    self.addr = addr
                    self.handler_cls = handler_cls
                    self.timeout = 2.0

                def handle_request(self):
                    handler = object.__new__(self.handler_cls)
                    handler.path = "/?state=s1&code=4/authcode_ok&scope=drive"
                    handler.send_response = lambda code: None
                    handler.send_header = lambda k, v: None
                    handler.end_headers = lambda: None
                    handler.wfile = io.BytesIO()
                    self.handler_cls.do_GET(handler)

                def server_close(self):
                    pass

            mock_contents = mock.MagicMock()
            with mock.patch.object(colab_bridge, "RCLONE_DRIVE_CONF_PATH", rc_conf_path), \
                 mock.patch("colab_bridge._build_rclone_drive_conf", return_value=""), \
                 mock.patch("colab_bridge.ColabRuntime", side_effect=FakeRuntime), \
                 mock.patch("colab_bridge._headless_get_authorized_session", return_value=AuthFalseSess()), \
                 mock.patch("colab_bridge._exec_isolated_vm_code", side_effect=fake_exec_isolated), \
                 mock.patch("colab_bridge.ContentsClient", return_value=mock_contents), \
                 mock.patch("colab_bridge.http.server.HTTPServer", FakeHTTPServer), \
                 mock.patch("colab_bridge._open_url_in_system_browser", side_effect=opened_urls.append):
                ok3, msg3 = colab_bridge._try_mount_google_drive_native(sess, log_fn=lambda _: None)

            self.assertTrue(ok3)
            self.assertIn("1999.0 GB", msg3)
            self.assertEqual(opened_urls, ["https://accounts.google.com/o/oauth2/auth?client_id=test_rc"])
            self.assertTrue(os.path.exists(rc_conf_path))
            with open(rc_conf_path, "r", encoding="utf-8") as rf:
                saved_conf_txt = rf.read()
            self.assertIn("ya29.loop", saved_conf_txt)
            self.assertIn("1//ref_loop", saved_conf_txt)
            self.assertTrue(any("CALLBACK_PATH = '/?state=s1&code=4/authcode_ok&scope=drive'" in c for c in vm_scripts))
            mock_contents.upload.assert_called_once()


def _load_app_fast_staging_helpers(tmp_root: str):
    with open(APP_PY_PATH, "r", encoding="utf-8") as f:
        tree = ast.parse(f.read(), filename=APP_PY_PATH)

    wanted_assigns = {
        "MINIMAX_H3_BF16_FILES",
        "MODEL_CATALOG",
        "COMFY_STANDARD_MODEL_SUBDIRS",
        "COMFY_PRESET_WORKFLOW_PACKS",
    }
    wanted_classes = {"GenerationAbortedError"}
    wanted_funcs = {
        "_is_drive_mounted_live",
        "_has_rclone_drive_remote",
        "_refresh_drive_mount_state",
        "_is_foreground_drive_busy",
        "_drop_disk_page_cache",
        "_validate_weight_file_fast",
        "_reclaim_local_cache_space",
        "_copy_from_drive_fast",
        "_batch_pull_from_drive_fast",
        "_resolve_comfyui_persistence_paths",
        "_sync_comfyui_hybrid_model_links",
        "_get_comfy_preset_packs_status",
        "_scan_comfyui_counts_and_outputs",
        "_refresh_comfyui_fs_snapshot_sync",
        "_trigger_bg_comfyui_fs_refresh",
        "get_comfyui_status_dict",
    }
    selected = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id in wanted_assigns for t in node.targets):
                selected.append(node)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id in wanted_assigns:
            selected.append(node)
        elif isinstance(node, ast.ClassDef) and node.name in wanted_classes:
            selected.append(node)
        elif isinstance(node, ast.FunctionDef) and node.name in wanted_funcs:
            selected.append(node)

    mod = ast.Module(body=selected, type_ignores=[])
    ast.fix_missing_locations(mod)

    ns: Dict[str, Any] = {
        "os": os,
        "json": json,
        "shutil": shutil,
        "struct": struct,
        "subprocess": subprocess,
        "threading": threading,
        "contextlib": contextlib,
        "time": time,
        "uuid": uuid,
        "Any": Any,
        "Dict": Dict,
        "List": List,
        "Optional": Optional,
        "Tuple": Tuple,
        "DRIVE_MOUNTED": True,
        "MODEL_BASE_ROOT": os.path.join(tmp_root, "drive_models"),
        "LEGACY_DRIVE_MODEL_ROOTS": [],
        "DEFAULT_OUTPUT_DIR": os.path.join(tmp_root, "outputs"),
        "_RCLONE_DRIVE_PROBE_CACHE": {"mtime": -1.0, "ts": 0.0, "ok": False},
        "_TELEMETRY_LOCK": threading.Lock(),
        "_CACHED_FILE_STATUS_MAP": {},
        "_FILE_STATUS_REFRESHING": set(),
        "_FOREGROUND_DRIVE_READ_COUNT": 0,
        "LOAD_CANCEL_EVENT": threading.Event(),
        "LOADED_RUNTIMES": {},
        "MODEL_DOWNLOAD_STATE": {"is_downloading": False, "is_loading_vram": False, "progress": 0.0, "message": ""},
        "COMFY_BACKEND": 28188,
        "COMFYUI_STATE": {
            "is_running": False,
            "is_starting": False,
            "is_syncing_drive": False,
            "is_downloading_weight": False,
            "installing_pack_id": "",
            "progress": 0.0,
            "status_message": "idle",
            "public_url": "",
            "local_port": 28188,
            "queue_running": 0,
            "queue_pending": 0,
            "persistence_mode": "local_only",
            "persistence_label": "local",
            "drive_persisted": False,
            "custom_nodes_count": 0,
            "models_count": 0,
            "workflows_count": 0,
            "last_sync_ts": 0.0,
        },
        "_COMFY_STATUS_CACHE": {"ts": 0.0, "counts": (0, 0, 0), "outputs": [], "packs": []},
        "_COMFY_FS_REFRESHING": False,
        "_CACHED_COMFY_FS_SNAPSHOT": {
            "ts": 0.0,
            "mode": "local_only",
            "label": "local",
            "is_drive": False,
            "persist_root": os.path.join(tmp_root, "comfy_persist"),
            "counts": (0, 0, 0),
            "outputs": [],
            "preset_packs": [],
        },
    }
    exec(compile(mod, APP_PY_PATH, "exec"), ns)
    return ns


class FastCloudLoadingSafetyTest(unittest.TestCase):
    def test_validate_weight_file_fast_catches_truncated_safetensors_and_bad_gguf(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns = _load_app_fast_staging_helpers(tmp)
            validate = ns["_validate_weight_file_fast"]

            # 1. Valid .safetensors (header + exact data_offsets[1] payload)
            hdr_bytes = json.dumps({"w": {"dtype": "BF16", "shape": [2, 2], "data_offsets": [0, 128]}}).encode("utf-8")
            valid_st = os.path.join(tmp, "valid.safetensors")
            with open(valid_st, "wb") as wf:
                wf.write(struct.pack("<Q", len(hdr_bytes)))
                wf.write(hdr_bytes)
                wf.write(b"\x01" * 128)
            ok_v, _ = validate(valid_st)
            self.assertTrue(ok_v)

            # 2. Truncated .safetensors (>64KB on disk, missing last 1024 bytes of declared tensor payload)
            big_hdr = json.dumps({"big": {"dtype": "BF16", "shape": [1024], "data_offsets": [0, 100 * 1024]}}).encode("utf-8")
            trunc_st = os.path.join(tmp, "truncated.safetensors")
            with open(trunc_st, "wb") as wf:
                wf.write(struct.pack("<Q", len(big_hdr)))
                wf.write(big_hdr)
                wf.write(b"\x02" * (99 * 1024))
            ok_t, reason_t = validate(trunc_st)
            self.assertFalse(ok_t)
            self.assertIn("截断", reason_t)

            # 3. Valid GGUF v3 vs corrupt magic
            valid_gguf = os.path.join(tmp, "ok.gguf")
            with open(valid_gguf, "wb") as wf:
                wf.write(b"GGUF" + struct.pack("<I", 3) + b"\x00" * (80 * 1024))
            self.assertTrue(validate(valid_gguf)[0])

            bad_gguf = os.path.join(tmp, "bad.gguf")
            with open(bad_gguf, "wb") as wf:
                wf.write(b"BAD!" + struct.pack("<I", 3) + b"\x00" * (80 * 1024))
            self.assertFalse(validate(bad_gguf)[0])

    def test_reclaim_local_cache_space_respects_backups_loaded_and_shared_encoders(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns = _load_app_fast_staging_helpers(tmp)
            ns["LOADED_RUNTIMES"]["qwen_image_21"] = {"model_id": "qwen_image_21"}

            with mock.patch("os.getcwd", return_value=tmp), \
                 mock.patch.dict(ns, {"_refresh_drive_mount_state": lambda: True}):
                drive_models = ns["MODEL_BASE_ROOT"]
                local_models = os.path.join(tmp, "models")

                # A. Unloaded model (z_image_turbo) WITH matching Drive backup -> MUST BE EVICTED
                z_rel = "transformer/diffusion_pytorch_model-00001-of-00003.safetensors"
                z_local = os.path.join(local_models, "Tongyi-MAI/Z-Image-Turbo", z_rel)
                z_drive = os.path.join(drive_models, "Tongyi-MAI/Z-Image-Turbo", z_rel)
                for p in (z_local, z_drive):
                    os.makedirs(os.path.dirname(p), exist_ok=True)
                    with open(p, "wb") as wf:
                        wf.write(b"Z" * 16384)

                # B. Unloaded model (qwen38_27b) WITHOUT Drive backup -> MUST NOT BE DELETED
                q_rel = "model-00001-of-00018.safetensors"
                q_local = os.path.join(local_models, "Qwen/Qwen3.8-27B", q_rel)
                os.makedirs(os.path.dirname(q_local), exist_ok=True)
                with open(q_local, "wb") as wf:
                    wf.write(b"Q" * 16384)

                # C. Loaded model (qwen_image_21) WITH Drive backup -> MUST NOT BE DELETED
                qi_rel = "vae/diffusion_pytorch_model.safetensors"
                qi_local = os.path.join(local_models, "Qwen/Qwen-Image-2.1", qi_rel)
                qi_drive = os.path.join(drive_models, "Qwen/Qwen-Image-2.1", qi_rel)
                for p in (qi_local, qi_drive):
                    os.makedirs(os.path.dirname(p), exist_ok=True)
                    with open(p, "wb") as wf:
                        wf.write(b"I" * 16384)

                # D. Shared encoder from MiniMax-H3 when target is minimax_h3_image -> encoder PROTECTED, DiT evictable
                h3_te_rel = "FL2VA/text_encoder/model-00001-of-00014.safetensors"
                h3_dit_rel = "FL2VA/transformer/model-00001-of-00013.safetensors"
                h3_te_local = os.path.join(local_models, "MiniMaxAI/MiniMax-H3", h3_te_rel)
                h3_te_drive = os.path.join(drive_models, "MiniMaxAI/MiniMax-H3", h3_te_rel)
                h3_dit_local = os.path.join(local_models, "MiniMaxAI/MiniMax-H3", h3_dit_rel)
                h3_dit_drive = os.path.join(drive_models, "MiniMaxAI/MiniMax-H3", h3_dit_rel)
                for p in (h3_te_local, h3_te_drive, h3_dit_local, h3_dit_drive):
                    os.makedirs(os.path.dirname(p), exist_ok=True)
                    with open(p, "wb") as wf:
                        wf.write(b"M" * 16384)

                freed = ns["_reclaim_local_cache_space"](32768, target_id="minimax_h3_image", tier="nvme")
                self.assertGreaterEqual(freed, 32768)
                self.assertFalse(os.path.exists(z_local))
                self.assertFalse(os.path.exists(h3_dit_local))
                self.assertTrue(os.path.exists(q_local))
                self.assertTrue(os.path.exists(qi_local))
                self.assertTrue(os.path.exists(h3_te_local))
                self.assertTrue(os.path.exists(z_drive))
                self.assertTrue(os.path.exists(h3_dit_drive))

    def test_batch_pull_from_drive_fast_batches_rclone_and_respects_cancel(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns = _load_app_fast_staging_helpers(tmp)
            rc_file = os.path.join(tmp, "rclone.conf")
            with open(rc_file, "w", encoding="utf-8") as f:
                f.write("[easycolab_gdrive]\ntype = drive\nscope = drive\ntoken = {\"access_token\":\"a\",\"refresh_token\":\"r\"}\n")

            drive_items = [
                (
                    f"/content/drive/MyDrive/EasyColab_Models/Qwen/Qwen-Image-2.1/text_encoder/model-0000{i}-of-00004.safetensors",
                    os.path.join(tmp, "nvme", f"text_encoder/model-0000{i}-of-00004.safetensors"),
                    4096,
                    f"text_encoder/model-0000{i}-of-00004.safetensors",
                )
                for i in range(1, 4)
            ]

            popen_calls = []

            class FakePopen:
                def __init__(self, cmd, **kwargs):
                    popen_calls.append(cmd)
                    dst_stage = cmd[3]
                    lst_idx = cmd.index("--files-from-raw") + 1
                    with open(cmd[lst_idx], "r", encoding="utf-8") as lf:
                        rel_lines = [ln.strip() for ln in lf if ln.strip()]
                    for rel_ln in rel_lines:
                        out_f = os.path.join(dst_stage, rel_ln)
                        os.makedirs(os.path.dirname(out_f), exist_ok=True)
                        with open(out_f, "wb") as wf:
                            wf.write(b"BATCHED_SHARD")
                    self.stderr = io.StringIO(
                        json.dumps({"stats": {"bytes": 12288, "speed": 600 * 1024 * 1024}}) + "\n"
                    )

                def poll(self):
                    return 0

                def wait(self, timeout=None):
                    return 0

            with mock.patch("os.path.expanduser", return_value=rc_file), \
                 mock.patch("shutil.which", return_value="/usr/local/bin/rclone"), \
                 mock.patch("subprocess.Popen", side_effect=FakePopen):
                res = ns["_batch_pull_from_drive_fast"](
                    drive_items, "Qwen-Image-2.1", prog_start=0.2, prog_end=0.6
                )

            self.assertEqual(len(popen_calls), 1)
            self.assertEqual(popen_calls[0][:3], ["rclone", "copy", "easycolab_gdrive:EasyColab_Models/Qwen/Qwen-Image-2.1"])
            self.assertIn("--files-from-raw", popen_calls[0])
            self.assertEqual(len(res), 3)
            for _, dst_p, _, _ in drive_items:
                self.assertTrue(os.path.isfile(dst_p))
            self.assertGreater(ns["MODEL_DOWNLOAD_STATE"]["progress"], 0.2)

            # Cancel event must raise GenerationAbortedError immediately
            cancel_ev = threading.Event()
            cancel_ev.set()
            with self.assertRaises(ns["GenerationAbortedError"]):
                ns["_batch_pull_from_drive_fast"](drive_items, "Cancelled", cancel_ev=cancel_ev)

    def test_get_comfyui_status_dict_is_nonblocking_while_bg_scan_slow(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns = _load_app_fast_staging_helpers(tmp)
            gate = threading.Event()
            refreshed = threading.Event()

            def slow_scan():
                gate.wait(timeout=2.0)
                refreshed.set()
                return (3, 7, 2), []

            ns["_scan_comfyui_counts_and_outputs"] = slow_scan
            ns["_resolve_comfyui_persistence_paths"] = lambda allow_probe=True: (
                os.path.join(tmp, "ComfyUI"),
                os.path.join(tmp, "drive_comfy"),
                "drive_symlink",
                "Google Drive 实时软链直连",
                True,
            )
            ns["_get_comfy_preset_packs_status"] = lambda persist_root, comfy_root="": [
                {"id": "wan22_i2v_flf2v", "ready": True, "installed_models": 4, "total_models": 4}
            ]

            t0 = time.monotonic()
            st = ns["get_comfyui_status_dict"]()
            dt = time.monotonic() - t0
            self.assertLess(dt, 0.20)
            self.assertEqual(st["persistence_mode"], "drive_symlink")
            self.assertTrue(len(st["preset_packs"]) > 0)
            gate.set()
            self.assertTrue(refreshed.wait(timeout=2.0))

    def test_sync_comfyui_hybrid_model_links_preserves_drive_and_local_hot_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            ns = _load_app_fast_staging_helpers(tmp)
            comfy_root = os.path.join(tmp, "ComfyUI")
            persist_root = os.path.join(tmp, "drive_comfy")
            drive_dm = os.path.join(persist_root, "models", "diffusion_models")
            os.makedirs(drive_dm, exist_ok=True)
            drive_model_a = os.path.join(drive_dm, "model_a.safetensors")
            with open(drive_model_a, "wb") as wf:
                wf.write(b"DRIVE_A")

            # Simulate legacy directory-level symlink models/diffusion_models -> drive_dm
            local_dm = os.path.join(comfy_root, "models", "diffusion_models")
            os.makedirs(os.path.dirname(local_dm), exist_ok=True)
            os.symlink(drive_dm, local_dm)

            ns["_sync_comfyui_hybrid_model_links"](comfy_root, persist_root)

            # Directory must become a real directory containing a per-file symlink to drive_model_a
            self.assertFalse(os.path.islink(local_dm))
            self.assertTrue(os.path.isdir(local_dm))
            linked_a = os.path.join(local_dm, "model_a.safetensors")
            self.assertTrue(os.path.islink(linked_a))
            self.assertEqual(os.path.realpath(linked_a), os.path.realpath(drive_model_a))
            self.assertTrue(os.path.isfile(drive_model_a))

            # Place a real local hot cache file model_b; re-running sync must keep it as regular file
            hot_b = os.path.join(local_dm, "model_b.safetensors")
            with open(hot_b, "wb") as wf:
                wf.write(b"HOT_B")
            drive_model_b = os.path.join(drive_dm, "model_b.safetensors")
            with open(drive_model_b, "wb") as wf:
                wf.write(b"HOT_B")

            ns["_sync_comfyui_hybrid_model_links"](comfy_root, persist_root)
            self.assertFalse(os.path.islink(hot_b))
            self.assertTrue(os.path.isfile(hot_b))
            yaml_p = os.path.join(comfy_root, "extra_model_paths.yaml")
            self.assertTrue(os.path.isfile(yaml_p))
            with open(yaml_p, "r", encoding="utf-8") as yf:
                self.assertIn(os.path.join(persist_root, "models"), yf.read())


if __name__ == "__main__":
    unittest.main()
