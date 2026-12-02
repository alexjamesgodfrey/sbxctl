"""Model gateway on the broker host: sandboxes reach the local cliproxy without holding its key.

Listens on 127.0.0.1 and is published to the tailnet with `tailscale serve --https=<port>`.
The tailnet policy lets only the profiles' sandbox tags (and your own devices) reach it. Every
request has its Authorization / x-api-key replaced with the real key read from a 0600 file,
then streams to the upstream (the cliproxy on this machine).
"""

from __future__ import annotations

import logging
from pathlib import Path

from aiohttp import ClientSession, ClientTimeout, TCPConnector, web

HOP = {"connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "trailer", "upgrade", "host"}
log = logging.getLogger("sbx-gateway")


def build(upstream: str, key_file: Path) -> web.Application:
    session: dict[str, ClientSession] = {}

    async def on_start(_app: web.Application) -> None:
        session["s"] = ClientSession(
            connector=TCPConnector(limit=128),
            timeout=ClientTimeout(total=None, sock_connect=15),
            auto_decompress=False,
        )

    async def on_stop(_app: web.Application) -> None:
        await session["s"].close()

    async def handle(request: web.Request) -> web.StreamResponse:
        key = key_file.read_text().strip()  # re-read so rotating the key needs no restart
        headers = {k: v for k, v in request.headers.items()
                   if k.lower() not in HOP and k.lower() not in ("authorization", "x-api-key")}
        headers["Authorization"] = f"Bearer {key}"
        async with session["s"].request(
            request.method, upstream + request.raw_path, headers=headers,
            data=request.content if request.body_exists else None, allow_redirects=False,
            skip_auto_headers={"Accept-Encoding", "User-Agent", "Content-Type"},
        ) as up:
            resp = web.StreamResponse(status=up.status, reason=up.reason)
            for k, v in up.headers.items():
                if k.lower() not in HOP:
                    resp.headers.add(k, v)
            await resp.prepare(request)
            async for chunk in up.content.iter_any():
                await resp.write(chunk)
            await resp.write_eof()
            log.info("%s %s -> %s (%s)", request.method, request.path[:60], up.status,
                     request.headers.get("Tailscale-User-Login") or request.headers.get("X-Forwarded-For", "-"))
            return resp

    app = web.Application(client_max_size=0)
    app.on_startup.append(on_start)
    app.on_cleanup.append(on_stop)
    app.router.add_route("*", "/{tail:.*}", handle)
    return app


def serve(upstream: str, key_file: Path, port: int) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    if not key_file.exists():
        raise SystemExit(f"model key file missing: {key_file}")
    web.run_app(build(upstream.rstrip("/"), key_file), host="127.0.0.1", port=port, access_log=None, print=None)
