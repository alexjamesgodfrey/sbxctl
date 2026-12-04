"""AWS Nitro Sandboxes host/sibling helper (Python standard library only).

Subcommands:
  proxy.py egress <config.json>    TLS-terminating header-injection proxy (runs OUTSIDE sandbox)
  proxy.py connect <config.json>   JWT-verified WebSocket relay to sandbox SSH relay (runs OUTSIDE sandbox)
  proxy.py identity <config.json>  Refreshes OIDC identity token file for sidecars
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

CHUNK = 1 << 16
HEAD_LIMIT = 1 << 17


def log(*parts: object) -> None:
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), *parts, flush=True)


# ---------------------------------------------------------------- TLS cert helpers


def openssl(*args: str, stdin: bytes | None = None) -> bytes:
    done = subprocess.run(["openssl", *args], input=stdin, capture_output=True)
    if done.returncode != 0:
        raise RuntimeError(f"openssl {args[0]}: {done.stderr.decode(errors='replace').strip()[-300:]}")
    return done.stdout


def ensure_ca(directory: str, ca_cert_pem: str | None, ca_key_pem: str | None, ca_cert_out: str | None) -> tuple[str, str]:
    os.makedirs(os.path.join(directory, "certs"), mode=0o700, exist_ok=True)
    key_path = os.path.join(directory, "ca.key")
    cert_path = os.path.join(directory, "ca.crt")
    if ca_cert_pem and ca_key_pem:
        with open(key_path, "w") as f:
            f.write(ca_key_pem)
        with open(cert_path, "w") as f:
            f.write(ca_cert_pem)
        os.chmod(key_path, 0o600)
    elif not (os.path.exists(key_path) and os.path.exists(cert_path)):
        openssl(
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", key_path, "-out", cert_path, "-days", "3650",
            "-subj", "/CN=sbx-nitro egress proxy",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign",
            "-addext", "subjectKeyIdentifier=hash",
            "-addext", "authorityKeyIdentifier=keyid:always,issuer",
        )
        os.chmod(key_path, 0o600)
    if ca_cert_out:
        os.makedirs(os.path.dirname(ca_cert_out) or ".", exist_ok=True)
        with open(cert_path, "rb") as src, open(ca_cert_out, "wb") as dst:
            dst.write(src.read())
    return key_path, cert_path


def certificate_for(directory: str, ca_key: str, ca_cert: str, host: str) -> tuple[str, str]:
    safe = hashlib.sha256(host.encode()).hexdigest()[:24]
    key = os.path.join(directory, "certs", safe + ".key")
    cert = os.path.join(directory, "certs", safe + ".crt")
    if not (os.path.exists(key) and os.path.exists(cert)):
        req = openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key, "-subj", f"/CN={host[:60]}")
        ext = os.path.join(directory, "certs", safe + ".ext")
        with open(ext, "w") as f:
            f.write(
                f"subjectAltName=DNS:{host}\n"
                "basicConstraints=CA:FALSE\n"
                "keyUsage=digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\n"
                "subjectKeyIdentifier=hash\n"
                "authorityKeyIdentifier=keyid,issuer\n"
            )
        signed = openssl("x509", "-req", "-CA", ca_cert, "-CAkey", ca_key, "-CAcreateserial", "-days", "825", "-extfile", ext, stdin=req)
        with open(cert, "wb") as f:
            f.write(signed)
        os.chmod(key, 0o600)
    return key, cert


# ---------------------------------------------------------------- HTTP framing


async def read_head(reader: asyncio.StreamReader) -> bytes:
    try:
        return await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError as e:
        if e.partial:
            raise ValueError("connection closed inside HTTP head") from e
        return b""
    except asyncio.LimitOverrunError as e:
        raise ValueError("HTTP head too long") from e


def parse_head(head: bytes) -> tuple[str, list[tuple[str, str]]]:
    lines = head[:-4].decode("latin-1").split("\r\n")
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        k, sep, v = line.partition(":")
        if sep:
            headers.append((k.strip(), v.strip()))
    return lines[0], headers


def get_header(headers: list[tuple[str, str]], name: str) -> str | None:
    target = name.lower()
    for k, v in headers:
        if k.lower() == target:
            return v
    return None


async def pump(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(CHUNK)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, ssl.SSLError, OSError, asyncio.CancelledError):
        pass


async def copy_exactly(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, count: int) -> None:
    while count > 0:
        data = await reader.read(min(CHUNK, count))
        if not data:
            raise ValueError("connection closed inside request body")
        writer.write(data)
        await writer.drain()
        count -= len(data)


async def copy_chunked(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while True:
        line = await reader.readline()
        if not line:
            raise ValueError("connection closed inside chunked body")
        writer.write(line)
        size = int(line.split(b";")[0].strip() or b"0", 16)
        if size == 0:
            while True:
                trailer = await reader.readline()
                writer.write(trailer)
                if trailer in (b"\r\n", b"\n", b""):
                    break
            await writer.drain()
            return
        await copy_exactly(reader, writer, size + 2)


def close_writer(writer: asyncio.StreamWriter | None) -> None:
    if writer is not None:
        try:
            writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------- egress header injection proxy


class EgressProxy:
    def __init__(self, cfg: dict) -> None:
        self.routes: dict[str, list[list[str]]] = {k.lower(): v for k, v in cfg.get("routes", {}).items()}
        directory = cfg.get("ca_dir") or tempfile.mkdtemp(prefix="sbx-nitro-ca-")
        ca_key, ca_cert = ensure_ca(directory, cfg.get("ca_cert"), cfg.get("ca_key"), cfg.get("ca_cert_out"))
        self.contexts: dict[str, ssl.SSLContext] = {}
        for host in self.routes:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*reversed(certificate_for(directory, ca_key, ca_cert, host)))
            ctx.set_alpn_protocols(["http/1.1"])
            self.contexts[host] = ctx
        self.base = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.base.load_cert_chain(*reversed(certificate_for(directory, ca_key, ca_cert, "localhost")))
        self.base.set_alpn_protocols(["http/1.1"])
        self.base.sni_callback = self._sni
        self.upstream_ssl = ssl.create_default_context()
        self.upstream_ssl.set_alpn_protocols(["http/1.1"])

    def _sni(self, sslobj: ssl.SSLObject, name: str | None, _ctx: ssl.SSLContext) -> None:
        if name:
            ctx = self.contexts.get(name.lower())
            if ctx is not None:
                sslobj.context = ctx

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        up_writer: asyncio.StreamWriter | None = None
        up_host: str | None = None
        back: asyncio.Task | None = None
        try:
            while True:
                if back is None:
                    head = await read_head(reader)
                else:
                    asking = asyncio.ensure_future(read_head(reader))
                    await asyncio.wait([asking, back], return_when=asyncio.FIRST_COMPLETED)
                    if not asking.done():
                        asking.cancel()
                        break
                    head = asking.result()
                if not head:
                    break
                first, headers = parse_head(head)
                host = (get_header(headers, "Host") or "").split(":")[0].lower()
                injected = self.routes.get(host)
                if injected is None or (up_host is not None and host != up_host):
                    writer.write(b"HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    await writer.drain()
                    break
                if up_writer is None:
                    up_reader, up_writer = await asyncio.open_connection(host, 443, ssl=self.upstream_ssl, server_hostname=host, limit=HEAD_LIMIT)
                    up_host = host
                    back = asyncio.create_task(pump(up_reader, writer))

                inject_names = {k.lower() for k, _ in injected}
                out_headers = [(k, v) for k, v in headers if k.lower() not in inject_names]
                for k, v in injected:
                    out_headers.append((k, v))
                raw_head = "\r\n".join([first, *(f"{k}: {v}" for k, v in out_headers), "", ""]).encode("latin-1")
                up_writer.write(raw_head)
                await up_writer.drain()

                te = (get_header(headers, "Transfer-Encoding") or "").lower()
                cl = get_header(headers, "Content-Length")
                if "chunked" in te:
                    await copy_chunked(reader, up_writer)
                elif cl:
                    await copy_exactly(reader, up_writer, int(cl))
        except Exception as e:
            log("egress error:", e)
        finally:
            if back is not None:
                back.cancel()
            close_writer(up_writer)
            close_writer(writer)


async def run_egress(cfg_path: str) -> None:
    with open(cfg_path) as f:
        cfg = json.load(f)
    proxy = EgressProxy(cfg)
    listen = cfg.get("listen", "0.0.0.0")
    port = int(cfg.get("port", 443))
    server = await asyncio.start_server(proxy.handle, listen, port, ssl=proxy.base, limit=HEAD_LIMIT)
    if cfg.get("ready_file"):
        with open(cfg["ready_file"], "w") as f:
            f.write("ready\n")
    log("egress ready", listen, port, list(proxy.routes))
    async with server:
        await server.serve_forever()


# ---------------------------------------------------------------- WebSocket connect gateway


def b64u_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def verify_jwt(token: str, secret_hex: str) -> dict | None:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    header_b64, payload_b64, sig_b64 = parts
    expected = hmac.new(bytes.fromhex(secret_hex), f"{header_b64}.{payload_b64}".encode(), hashlib.sha256).digest()
    try:
        actual = b64u_decode(sig_b64)
        if not hmac.compare_digest(expected, actual):
            return None
        claims = json.loads(b64u_decode(payload_b64).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(claims, dict):
        return None
    if float(claims.get("exp", 0)) < time.time():
        return None
    return claims


async def run_connect(cfg_path: str) -> None:
    with open(cfg_path) as f:
        cfg = json.load(f)
    secret_hex = cfg["secret_hex"]
    listen = cfg.get("listen", "0.0.0.0")
    port = int(cfg.get("port", 8443))
    header_name = cfg.get("header", "Authorization").lower()
    metadata_header = cfg.get("metadata_header", "X-Verified-User-Data")
    tls_ctx: ssl.SSLContext | None = None
    if cfg.get("tls_cert") and cfg.get("tls_key"):
        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.load_cert_chain(cfg["tls_cert"], cfg["tls_key"])

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        up_writer: asyncio.StreamWriter | None = None
        try:
            head = await read_head(reader)
            if not head:
                return
            first, headers = parse_head(head)
            if first.startswith("GET /healthz "):
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                await writer.drain()
                return
            auth = get_header(headers, header_name) or ""
            scheme, _, raw_token = auth.partition(" ")
            token = raw_token if scheme.lower() == "bearer" else auth
            claims = verify_jwt(token, secret_hex)
            if not claims or not claims.get("target") or not claims.get("port"):
                writer.write(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nunauthorized")
                await writer.drain()
                return
            target = str(claims["target"])
            target_port = int(claims["port"])
            metadata = str(claims.get("metadata", ""))

            up_reader, up_writer = await asyncio.open_connection(target, target_port, limit=HEAD_LIMIT)
            fwd_headers = [(k, v) for k, v in headers if k.lower() not in (header_name, metadata_header.lower())]
            fwd_headers.append((metadata_header, metadata))
            fwd_head = "\r\n".join([first, *(f"{k}: {v}" for k, v in fwd_headers), "", ""]).encode("latin-1")
            up_writer.write(fwd_head)
            await up_writer.drain()
            await asyncio.gather(pump(reader, up_writer), pump(up_reader, writer), return_exceptions=True)
        except Exception as e:
            log("connect error:", e)
        finally:
            close_writer(up_writer)
            close_writer(writer)

    server = await asyncio.start_server(handle, listen, port, ssl=tls_ctx, limit=HEAD_LIMIT)
    if cfg.get("ready_file"):
        with open(cfg["ready_file"], "w") as f:
            f.write("ready\n")
    log("connect gateway ready", listen, port)
    async with server:
        await server.serve_forever()


# ---------------------------------------------------------------- identity token writer


def run_identity(cfg_path: str) -> None:
    with open(cfg_path) as f:
        cfg = json.load(f)
    out_file = cfg["out_file"]
    interval = int(cfg.get("interval_seconds", 300))
    os.makedirs(os.path.dirname(out_file) or ".", exist_ok=True)
    while True:
        token: str | None = None
        if cfg.get("token_url"):
            req = urllib.request.Request(cfg["token_url"], headers=cfg.get("headers", {}))
            with urllib.request.urlopen(req, timeout=15) as resp:
                token = resp.read().decode().strip()
        elif cfg.get("static_token"):
            token = str(cfg["static_token"]).strip()
        if token:
            tmp = f"{out_file}.tmp"
            with open(tmp, "w") as f:
                f.write(token)
            os.chmod(tmp, 0o600)
            os.replace(tmp, out_file)
        time.sleep(interval)


def main() -> None:
    if len(sys.argv) < 3:
        raise SystemExit("usage: proxy.py <egress|connect|identity> <config.json>")
    mode, cfg_path = sys.argv[1], sys.argv[2]
    if mode == "egress":
        asyncio.run(run_egress(cfg_path))
    elif mode == "connect":
        asyncio.run(run_connect(cfg_path))
    elif mode == "identity":
        run_identity(cfg_path)
    else:
        raise SystemExit(f"unknown mode: {mode}")


if __name__ == "__main__":
    main()
