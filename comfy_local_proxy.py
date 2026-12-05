"""Local loopback reverse proxy that injects EasyColab Basic Auth for ComfyUI."""

import argparse
import asyncio
import base64
import contextlib
import os
import ssl
import sys
import urllib.parse


class ForbiddenRequestError(Exception):
    """Raised when an incoming local proxy request fails CSRF / Origin validation."""


def _is_allowed_local_origin(origin_value: str, local_port: int | None) -> bool:
    parsed = urllib.parse.urlsplit(origin_value.strip())
    if parsed.scheme.lower() != "http":
        return False
    host = (parsed.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost", "::1"):
        return False
    if local_port is not None and parsed.port != local_port:
        return False
    return parsed.path in ("", "/") and not parsed.query and not parsed.fragment


def _rewrite_request_head(
    raw_head: bytes,
    target_scheme: str,
    target_netloc: str,
    basic_token: str,
    local_port: int | None = None,
) -> tuple[bytes, bool]:
    """Rewrite incoming HTTP/1.x request headers for the authenticated upstream."""
    text = raw_head.decode("latin-1")
    lines = text.split("\r\n")
    if not lines:
        return raw_head, False

    request_line = lines[0]
    target_origin = f"{target_scheme}://{target_netloc}"
    is_websocket = False
    has_origin = False
    connection_val = ""
    kept_headers: list[str] = []

    drop_names = {
        "host",
        "authorization",
        "proxy-connection",
        "sec-fetch-site",
        "connection",
    }

    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        low = name.strip().lower()
        val = value.strip()

        if low == "sec-fetch-site":
            if val.lower() == "cross-site":
                raise ForbiddenRequestError("Cross-site request blocked")
            continue
        if low == "upgrade" and val.lower() == "websocket":
            is_websocket = True
        if low == "connection":
            connection_val = val
            continue
        if low in drop_names:
            continue
        if low == "origin":
            if not _is_allowed_local_origin(val, local_port):
                raise ForbiddenRequestError(f"Foreign origin blocked: {val}")
            has_origin = True
            kept_headers.append(f"Origin: {target_origin}")
            continue
        if low == "referer":
            parsed_ref = urllib.parse.urlsplit(val)
            rewritten_ref = urllib.parse.urlunsplit(
                (target_scheme, target_netloc, parsed_ref.path, parsed_ref.query, parsed_ref.fragment)
            )
            kept_headers.append(f"Referer: {rewritten_ref}")
            continue
        kept_headers.append(f"{name.strip()}: {val}")

    kept_headers.append(f"Host: {target_netloc}")
    kept_headers.append(f"Authorization: Basic {basic_token}")
    if is_websocket:
        if not has_origin:
            kept_headers.append(f"Origin: {target_origin}")
        kept_headers.append(f"Connection: {connection_val or 'Upgrade'}")
    else:
        kept_headers.append("Connection: close")

    rebuilt = "\r\n".join([request_line, *kept_headers, "", ""]).encode("latin-1")
    return rebuilt, is_websocket


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError, OSError):
        pass
    finally:
        with contextlib.suppress(Exception):
            if writer.can_write_eof():
                writer.write_eof()


async def _handle_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    target_scheme: str,
    target_host: str,
    target_port: int,
    target_netloc: str,
    basic_token: str,
    ssl_ctx: ssl.SSLContext | None,
    local_port: int | None = None,
) -> None:
    server_writer: asyncio.StreamWriter | None = None
    try:
        try:
            raw_head = await asyncio.wait_for(client_reader.readuntil(b"\r\n\r\n"), timeout=30.0)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, OSError):
            return

        head_only = raw_head[:-4]
        try:
            rewritten_head, is_websocket = _rewrite_request_head(
                head_only,
                target_scheme=target_scheme,
                target_netloc=target_netloc,
                basic_token=basic_token,
                local_port=local_port,
            )
        except ForbiddenRequestError:
            client_writer.write(
                b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nForbidden"
            )
            await client_writer.drain()
            return

        server_reader, server_writer = await asyncio.wait_for(
            asyncio.open_connection(target_host, target_port, ssl=ssl_ctx),
            timeout=20.0,
        )
        server_writer.write(rewritten_head)
        await server_writer.drain()

        t_c2s = asyncio.create_task(_pipe(client_reader, server_writer))
        t_s2c = asyncio.create_task(_pipe(server_reader, client_writer))
        done, pending = await asyncio.wait(
            {t_c2s, t_s2c},
            return_when=asyncio.FIRST_COMPLETED,
        )
        # Close immediately if upstream finished or if either side of a WebSocket closed.
        if t_s2c in done or is_websocket:
            for task in pending:
                task.cancel()
            with contextlib.suppress(Exception):
                await asyncio.gather(*pending, return_exceptions=True)
        else:
            # Client finished sending request body / EOF; wait briefly for upstream response.
            with contextlib.suppress(Exception):
                await asyncio.wait_for(t_s2c, timeout=30.0)
    except Exception:
        pass
    finally:
        for w in (server_writer, client_writer):
            if w is not None:
                with contextlib.suppress(Exception):
                    w.close()
                    await w.wait_closed()


async def _run_proxy(target_url: str, password: str, listen_port: int) -> None:
    parsed = urllib.parse.urlsplit(target_url.strip())
    scheme = (parsed.scheme or "https").lower()
    host = parsed.hostname or ""
    if not host:
        raise ValueError(f"Invalid target URL: {target_url}")
    port = parsed.port or (443 if scheme == "https" else 80)
    netloc = parsed.netloc
    ssl_ctx = ssl.create_default_context() if scheme == "https" else None
    basic_token = base64.b64encode(f"easycolab:{password}".encode("utf-8")).decode("ascii")

    bound_port_box: list[int | None] = [None]
    server = await asyncio.start_server(
        lambda r, w: _handle_client(r, w, scheme, host, port, netloc, basic_token, ssl_ctx, bound_port_box[0]),
        host="127.0.0.1",
        port=listen_port,
        limit=1024 * 1024,
    )
    bound_port = server.sockets[0].getsockname()[1]
    bound_port_box[0] = bound_port
    print(f"PROXY_READY:{bound_port}", flush=True)
    async with server:
        await server.serve_forever()


def main() -> int:
    parser = argparse.ArgumentParser(description="EasyColab local authenticated proxy for ComfyUI")
    parser.add_argument("--target", required=True, help="Upstream ComfyUI URL (e.g. https://xxx.trycloudflare.com)")
    parser.add_argument("--port", type=int, default=0, help="Local loopback port (0 for ephemeral)")
    parser.add_argument("--password-stdin", action="store_true", help="Read management password from stdin")
    args = parser.parse_args()

    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = os.environ.get("EASYCOLAB_PROXY_PASSWORD", "").strip()

    if not password:
        print("PROXY_ERROR: missing password", file=sys.stderr, flush=True)
        return 2

    try:
        asyncio.run(_run_proxy(args.target, password, args.port))
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        print(f"PROXY_ERROR: {exc}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
