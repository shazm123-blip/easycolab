import ast
import ipaddress
import json
import os
import pathlib
import re
import shutil
import socket
import sys
import threading
import time
import unittest
import urllib.parse
import uuid
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import runtime_auth


def _load_app_symbols(names: List[str]) -> Dict[str, Any]:
    """Load pure helper functions/classes from app.py without importing torch/gradio."""
    src = (REPO_ROOT / "app.py").read_text(encoding="utf-8")
    tree = ast.parse(src, filename="app.py")
    want = set(names)
    selected = [
        node for node in tree.body
        if (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name in want)
        or (
            isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id in want for t in node.targets)
        )
    ]
    mod = ast.Module(body=selected, type_ignores=[])
    ns: Dict[str, Any] = {
        "Any": Any,
        "Dict": Dict,
        "List": List,
        "Optional": Optional,
        "Tuple": Tuple,
        "ipaddress": ipaddress,
        "json": json,
        "os": os,
        "re": re,
        "shutil": shutil,
        "socket": socket,
        "threading": threading,
        "time": time,
        "urllib": urllib,
        "uuid": uuid,
    }
    exec(compile(mod, "app.py", "exec"), ns)
    return ns


class TestRuntimeAuthConfig(unittest.TestCase):
    def test_nginx_config_has_private_temp_paths_and_csrf_guards(self):
        cfg = runtime_auth.nginx_config("/tmp/easycolab-auth-test")
        for directive in (
            'client_body_temp_path "/tmp/easycolab-auth-test/client_body_temp";',
            'proxy_temp_path "/tmp/easycolab-auth-test/proxy_temp";',
            'fastcgi_temp_path "/tmp/easycolab-auth-test/fastcgi_temp";',
            'uwsgi_temp_path "/tmp/easycolab-auth-test/uwsgi_temp";',
            'scgi_temp_path "/tmp/easycolab-auth-test/scgi_temp";',
        ):
            self.assertIn(directive, cfg)
        self.assertIn("if ($http_sec_fetch_site = cross-site) { return 403; }", cfg)
        self.assertIn('if ($origin_check != "") { return 403; }', cfg)

    def test_authenticated_ingress_rejects_invalid_passwords(self):
        for bad_pw in ("short", "a" * 24 + "!", "密码" * 16, "with space " * 4):
            with self.assertRaises(ValueError):
                with runtime_auth.authenticated_ingress(bad_pw):
                    pass


class TestAppSecurityAndParserRegressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ns = _load_app_symbols([
            "_validate_public_http_url",
            "_extract_qwen_tool_calls",
            "_IncrementalQwenStreamParser",
        ])

    def test_ssrf_validator_blocks_loopback_private_and_non_http(self):
        validate = self.ns["_validate_public_http_url"]
        for bad_url in (
            "file:///etc/passwd",
            "http://127.0.0.1:27860/minimax_api/status",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]:28188/prompt",
            "http://10.0.0.1/internal",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_url}"):
                validate(bad_url)

        fake_public_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        with mock.patch.object(socket, "getaddrinfo", return_value=fake_public_dns):
            validate("https://example.com/image.png")

        fake_rebinding_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80))]
        with mock.patch.object(socket, "getaddrinfo", return_value=fake_rebinding_dns):
            with self.assertRaises(ValueError):
                validate("https://rebind.example.com/pic.jpg")

    def test_incremental_qwen_parser_exits_tool_call_and_handles_mid_chunk_think(self):
        Parser = self.ns["_IncrementalQwenStreamParser"]
        p = Parser(start_in_thinking=False)
        chunks = [
            "Hello ",
            "<think>inner ",
            "thought</think>\nAfter think ",
            "<tool_call>{\"name\":\"get_weather\",\"arguments\":{\"city\":\"Tokyo\"}}</tool_",
            "call>\nFinal answer!",
        ]
        events: List[Tuple[str, str]] = []
        for ch in chunks:
            events.extend(p.feed(ch))
        tail_events, tool_calls = p.finish()
        events.extend(tail_events)

        thinking = "".join(v for k, v in events if k == "thinking")
        text = "".join(v for k, v in events if k == "text")
        self.assertEqual(thinking, "inner thought")
        self.assertIn("Hello ", text)
        self.assertIn("After think ", text)
        self.assertIn("Final answer!", text)
        self.assertNotIn("<think>", text)
        self.assertNotIn("<tool_call>", text)
        self.assertEqual(len(tool_calls), 1)
        self.assertEqual(tool_calls[0]["name"], "get_weather")
        self.assertEqual(tool_calls[0]["arguments"], {"city": "Tokyo"})


class TestColdStartNonBlockingDriveIO(unittest.TestCase):
    def test_cold_cache_model_files_status_does_not_block_on_drive(self):
        ns = _load_app_symbols([
            "_trigger_bg_file_status_refresh",
            "_get_cached_model_files_status",
        ])
        ns["_TELEMETRY_LOCK"] = threading.Lock()
        ns["_CACHED_FILE_STATUS_MAP"] = {}
        ns["_FILE_STATUS_REFRESHING"] = set()
        ns["DRIVE_MOUNTED"] = True
        ns["MODEL_DOWNLOAD_STATE"] = {"is_downloading": False, "is_loading_vram": False}

        gate = threading.Event()
        bg_started = threading.Event()

        def slow_drive_check(model_id):
            bg_started.set()
            gate.wait(timeout=2.0)
            return {"selected_model_id": model_id, "downloaded_count": 29, "total_count": 29}

        ns["check_model_files_status"] = slow_drive_check
        ns["_fast_local_model_files_status"] = lambda model_id: {
            "selected_model_id": model_id,
            "downloaded_count": 0,
            "total_count": 29,
            "fast_local": True,
        }

        t0 = time.monotonic()
        res = ns["_get_cached_model_files_status"]("minimax_h3")
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.25)
        self.assertTrue(res.get("fast_local"))
        self.assertTrue(bg_started.wait(timeout=1.0))
        gate.set()

    def test_cold_telemetry_snapshot_skips_blocking_drive_disk_usage(self):
        ns = _load_app_symbols([
            "_get_storage_metrics_dict",
            "_sample_live_hardware_telemetry_once",
            "get_live_telemetry_snapshot",
        ])
        ns["_TELEMETRY_LOCK"] = threading.Lock()
        ns["_CACHED_LIVE_TELEMETRY"] = {}
        ns["_CACHED_DRIVE_METRICS"] = {"ts": 0.0, "drive_total_gb": 0.0, "drive_used_gb": 0.0, "drive_free_gb": 0.0}
        ns["DRIVE_MOUNTED"] = True
        ns["_get_system_ram_gb"] = lambda: (64.0, 48.0)
        ns["_refresh_drive_mount_state"] = lambda: True
        ns["estimate_cu_burn_rate"] = lambda _name: 2.0

        fake_cuda = mock.MagicMock()
        fake_cuda.is_available.return_value = False
        fake_torch = mock.MagicMock()
        fake_torch.cuda = fake_cuda
        ns["torch"] = fake_torch

        real_disk_usage = shutil.disk_usage
        seen_paths: List[str] = []

        def guarded_disk_usage(p):
            seen_paths.append(p)
            if p.startswith("/content/drive"):
                raise AssertionError("Cold-start telemetry must not call disk_usage on Drive FUSE")
            return real_disk_usage(p)

        with mock.patch.object(shutil, "disk_usage", side_effect=guarded_disk_usage):
            snap = ns["get_live_telemetry_snapshot"]()

        self.assertIn("ram_total_gb", snap)
        self.assertFalse(any(p.startswith("/content/drive") for p in seen_paths))

    def test_load_persisted_custom_models_can_skip_drive(self):
        ns = _load_app_symbols(["_load_persisted_custom_models"])
        ns["CUSTOM_MODELS_LOCK"] = threading.Lock()
        ns["BUILTIN_MODEL_IDS"] = set()
        ns["MODEL_CATALOG"] = {}
        ns["_get_custom_models_json_paths"] = lambda: [
            "/content/drive/MyDrive/EasyColab_Models/custom_models.json",
            "/tmp/nonexistent_easycolab_local_custom_models.json",
        ]

        checked: List[str] = []

        def spy_exists(p):
            checked.append(p)
            return False

        with mock.patch.object(os.path, "exists", side_effect=spy_exists):
            ns["_load_persisted_custom_models"](include_drive=False)

        self.assertFalse(any(p.startswith("/content/drive") for p in checked))
        self.assertIn("/tmp/nonexistent_easycolab_local_custom_models.json", checked)


if __name__ == "__main__":
    unittest.main()
