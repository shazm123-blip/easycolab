import base64
import http.server
import os
import subprocess
import sys
import threading
import unittest
import urllib.error
import urllib.request

from comfy_local_proxy import ForbiddenRequestError, _rewrite_request_head


class TestComfyLocalProxy(unittest.TestCase):
    def test_rewrite_headers_http_and_websocket(self):
        token = base64.b64encode(b"easycolab:secret-pw").decode("ascii")
        raw_http = (
            b"GET /api/prompt HTTP/1.1\r\n"
            b"Host: 127.0.0.1:54321\r\n"
            b"Origin: http://127.0.0.1:54321\r\n"
            b"Referer: http://127.0.0.1:54321/?view=1\r\n"
            b"Sec-Fetch-Site: same-origin\r\n"
            b"Connection: keep-alive\r\n"
        )
        out_http, is_ws = _rewrite_request_head(
            raw_http, "https", "demo.trycloudflare.com", token, local_port=54321
        )
        self.assertFalse(is_ws)
        text = out_http.decode("latin-1")
        self.assertIn("Host: demo.trycloudflare.com\r\n", text)
        self.assertIn(f"Authorization: Basic {token}\r\n", text)
        self.assertIn("Origin: https://demo.trycloudflare.com\r\n", text)
        self.assertIn("Referer: https://demo.trycloudflare.com/?view=1\r\n", text)
        self.assertIn("Connection: close\r\n", text)
        self.assertNotIn("Sec-Fetch-Site", text)

        raw_ws = (
            b"GET /ws?clientId=abc HTTP/1.1\r\n"
            b"Host: 127.0.0.1:54321\r\n"
            b"Origin: http://127.0.0.1:54321\r\n"
            b"Upgrade: websocket\r\n"
            b"Connection: Upgrade\r\n"
        )
        out_ws, is_ws2 = _rewrite_request_head(
            raw_ws, "https", "demo.trycloudflare.com", token, local_port=54321
        )
        self.assertTrue(is_ws2)
        ws_text = out_ws.decode("latin-1")
        self.assertIn("Connection: Upgrade\r\n", ws_text)
        self.assertIn("Origin: https://demo.trycloudflare.com\r\n", ws_text)

    def test_rejects_cross_site_and_foreign_origin(self):
        token = base64.b64encode(b"easycolab:secret-pw").decode("ascii")
        cross_site_req = (
            b"POST /api/prompt HTTP/1.1\r\n"
            b"Host: 127.0.0.1:54321\r\n"
            b"Sec-Fetch-Site: cross-site\r\n"
        )
        with self.assertRaises(ForbiddenRequestError):
            _rewrite_request_head(
                cross_site_req, "https", "demo.trycloudflare.com", token, local_port=54321
            )

        foreign_origin_req = (
            b"POST /api/prompt HTTP/1.1\r\n"
            b"Host: 127.0.0.1:54321\r\n"
            b"Origin: https://evil.example\r\n"
        )
        with self.assertRaises(ForbiddenRequestError):
            _rewrite_request_head(
                foreign_origin_req, "https", "demo.trycloudflare.com", token, local_port=54321
            )

        wrong_port_req = (
            b"POST /api/prompt HTTP/1.1\r\n"
            b"Host: 127.0.0.1:54321\r\n"
            b"Origin: http://127.0.0.1:9999\r\n"
        )
        with self.assertRaises(ForbiddenRequestError):
            _rewrite_request_head(
                wrong_port_req, "https", "demo.trycloudflare.com", token, local_port=54321
            )

    def test_end_to_end_proxy_injects_auth_without_client_prompt(self):
        password = "test-management-password-123456"
        expected_auth = "Basic " + base64.b64encode(f"easycolab:{password}".encode()).decode("ascii")

        class GuardedHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def _check_auth(self) -> bool:
                if self.headers.get("Authorization") != expected_auth:
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Basic realm="EasyColab"')
                    self.end_headers()
                    return False
                if self.headers.get("Sec-Fetch-Site") == "cross-site":
                    self.send_response(403)
                    self.end_headers()
                    return False
                origin = self.headers.get("Origin", "")
                if origin and origin != f"http://{self.headers.get('Host')}":
                    self.send_response(403)
                    self.end_headers()
                    return False
                return True

            def do_GET(self):
                if not self._check_auth():
                    return
                payload = f"GET_OK:{self.path}".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_POST(self):
                if not self._check_auth():
                    return
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                payload = b"POST_OK:" + body
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GuardedHandler)
        upstream_port = upstream.server_address[1]
        t = threading.Thread(target=upstream.serve_forever, daemon=True)
        t.start()

        proxy_script = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "comfy_local_proxy.py")
        )
        proc = subprocess.Popen(
            [
                sys.executable,
                proxy_script,
                "--target",
                f"http://127.0.0.1:{upstream_port}",
                "--port",
                "0",
                "--password-stdin",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(password + "\n")
            proc.stdin.flush()
            ready_line = proc.stdout.readline().strip()
            self.assertTrue(ready_line.startswith("PROXY_READY:"), msg=ready_line)
            proxy_port = int(ready_line.split(":", 1)[1])

            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(f"http://127.0.0.1:{proxy_port}/canvas?tab=1", timeout=5) as r1:
                self.assertEqual(r1.status, 200)
                self.assertEqual(r1.read(), b"GET_OK:/canvas?tab=1")

            req_post = urllib.request.Request(
                f"http://127.0.0.1:{proxy_port}/api/prompt",
                data=b'{"prompt":1}',
                headers={"Origin": f"http://127.0.0.1:{proxy_port}"},
                method="POST",
            )
            with opener.open(req_post, timeout=5) as r2:
                self.assertEqual(r2.status, 200)
                self.assertEqual(r2.read(), b'POST_OK:{"prompt":1}')

            req_evil = urllib.request.Request(
                f"http://127.0.0.1:{proxy_port}/api/prompt",
                data=b'{"prompt":2}',
                headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(req_evil, timeout=5)
            self.assertEqual(ctx.exception.code, 403)
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            upstream.shutdown()
            upstream.server_close()


if __name__ == "__main__":
    unittest.main()
