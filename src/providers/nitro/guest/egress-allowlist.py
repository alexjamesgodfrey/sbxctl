"""The egress proxy of one sandbox: it adds request headers that the sandbox must not hold.

It runs in a pod of its own next to the sandbox, never in it. The sandbox resolves each domain
with a header rule to this pod, and trusts the certificate authority this proxy signs with (the
key stays here). The proxy ends TLS, sets the rule's headers, and passes the request on to the
real host. Python standard library and the `openssl` command only.

    egress.py <config.json>     {"routes": {domain: [[header, value], ...]}, "ca_cert", "ca_key"}
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse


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


def certificate_for_hosts(directory: str, ca_key: str, ca_cert: str, hosts: list[str]) -> tuple[str, str]:
    unique = sorted({h.strip().lower() for h in hosts if h and h.strip()}) or ["localhost"]
    safe = hashlib.sha256("\n".join(unique).encode()).hexdigest()[:24]
    key = os.path.join(directory, "certs", safe + ".key")
    cert = os.path.join(directory, "certs", safe + ".crt")
    if not (os.path.exists(key) and os.path.exists(cert)):
        req = openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key, "-subj", f"/CN={unique[0][:60]}")
        sans: list[str] = []
        for h in unique:
            try:
                ipaddress.ip_address(h)
                sans.append(f"IP:{h}")
            except ValueError:
                sans.append(f"DNS:{h}")
        ext = os.path.join(directory, "certs", safe + ".ext")
        with open(ext, "w") as f:
            f.write(
                f"subjectAltName={','.join(sans)}\n"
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


def certificate_for(directory: str, ca_key: str, ca_cert: str, host: str) -> tuple[str, str]:
    return certificate_for_hosts(directory, ca_key, ca_cert, [host])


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


def parse_sidecar_target(target: str) -> tuple[str, int]:
    host, sep, port_str = target.rpartition(":")
    if not sep or not host:
        return target.lower(), 443
    return host.strip("[]").lower(), int(port_str)


def parse_host_port(authority: str, default_port: int = 443) -> tuple[str, int] | None:
    authority = authority.strip()
    if not authority or any(c.isspace() for c in authority):
        return None
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            return None
        host = authority[1:end]
        rest = authority[end + 1 :]
        if not rest:
            return host.lower(), default_port
        if not rest.startswith(":") or not rest[1:].isdigit():
            return None
        port = int(rest[1:])
    elif ":" in authority:
        host, sep, port_str = authority.rpartition(":")
        if not host or not sep or not port_str.isdigit():
            return None
        port = int(port_str)
    else:
        host, port = authority, default_port
    if port < 1 or port > 65535:
        return None
    return host.rstrip(".").lower(), port


def is_private_or_special_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return is_private_or_special_ip(ip.ipv4_mapped)
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


class EgressProxy:
    def __init__(self, cfg: dict) -> None:
        self.routes: dict[str, list[list[str]]] = {k.lower(): v for k, v in cfg.get("routes", {}).items()}
        self.port = int(cfg.get("port", 443))
        self.allow_only = bool(cfg.get("allow_only", False))
        self.proxy_port = int(cfg.get("proxy_port", 3128))
        self.sidecar_routes: dict[str, tuple[str, int]] = {
            k.rstrip(".").lower(): parse_sidecar_target(str(v))
            for k, v in cfg.get("sidecar_routes", {}).items()
        }
        self.exact_domains: set[str] = set()
        self.wild_suffixes: list[str] = []
        self.allow_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for entry in cfg.get("allow", []):
            item = str(entry).strip().lower()
            if not item:
                continue
            if "/" in item:
                self.allow_cidrs.append(ipaddress.ip_network(item, strict=False))
            elif item.startswith("*."):
                self.wild_suffixes.append(item[2:].rstrip("."))
            else:
                self.exact_domains.add(item.rstrip("."))

        self.base: ssl.SSLContext | None = None
        self.contexts: dict[str, ssl.SSLContext] = {}
        if self.routes or cfg.get("ca_cert") or cfg.get("ca_key"):
            directory = cfg.get("ca_dir") or tempfile.mkdtemp(prefix="sbx-nitro-ca-")
            ca_key, ca_cert = ensure_ca(directory, cfg.get("ca_cert"), cfg.get("ca_key"), cfg.get("ca_cert_out"))
            key_path, cert_path = certificate_for_hosts(directory, ca_key, ca_cert, ["localhost", *self.routes.keys()])
            self.base = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.base.load_cert_chain(cert_path, key_path)
            self.base.set_alpn_protocols(["http/1.1"])
            self.contexts = {host: self.base for host in self.routes}
        self.upstream_ssl = ssl.create_default_context()
        self.upstream_ssl.set_alpn_protocols(["http/1.1"])

    def match_domain(self, host: str) -> bool:
        if host in self.exact_domains:
            return True
        return any(host.endswith("." + suffix) for suffix in self.wild_suffixes)

    def match_cidr(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None and self.match_cidr(ip.ipv4_mapped):
            return True
        return any(ip in net for net in self.allow_cidrs)

    async def resolve_allowed(self, host: str, port: int, *, require_tls_for_domain: bool) -> tuple[str, int, str]:
        if host in self.routes:
            if port != 443:
                return "", 0, "only port 443 is permitted for header-injected hosts"
            return "127.0.0.1", self.port, ""
        if host in self.sidecar_routes:
            target_host, target_port = self.sidecar_routes[host]
            if port not in (443, target_port):
                return "", 0, "port not permitted for sidecar domain"
            return target_host, target_port, ""
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None:
            if not self.match_cidr(ip):
                return "", 0, f"destination {host}:{port} is not in [egress] allow"
            return str(ip), port, ""
        if require_tls_for_domain and port != 443:
            return "", 0, "domain destinations only permit TLS on port 443"
        if not self.match_domain(host):
            return "", 0, f"destination {host}:{port} is not in [egress] allow"
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as e:
            return "", 0, f"DNS lookup failed for {host}: {e}"
        candidates: list[str] = []
        for _fam, _type, _proto, _canon, sockaddr in infos:
            raw_ip = sockaddr[0].split("%")[0]
            try:
                parsed = ipaddress.ip_address(raw_ip)
            except ValueError:
                continue
            if is_private_or_special_ip(parsed) and not self.match_cidr(parsed):
                return "", 0, f"destination {host} resolved to blocked address {parsed}"
            if raw_ip not in candidates:
                candidates.append(raw_ip)
        if not candidates:
            return "", 0, f"no addresses returned for {host}"
        return candidates[0], port, ""

    async def handle_connect(self, writer: asyncio.StreamWriter, reader: asyncio.StreamReader, authority: str) -> None:
        parsed = parse_host_port(authority, 443)
        if parsed is None:
            writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return
        host, port = parsed
        up_host, up_port, err = await self.resolve_allowed(host, port, require_tls_for_domain=True)
        if err:
            msg = f"sbx egress blocked: {err}\n".encode()
            writer.write(
                f"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {len(msg)}\r\nConnection: close\r\n\r\n".encode()
                + msg
            )
            await writer.drain()
            return
        up_writer: asyncio.StreamWriter | None = None
        try:
            up_reader, up_writer = await asyncio.open_connection(up_host, up_port, limit=HEAD_LIMIT)
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            t1 = asyncio.create_task(pump(reader, up_writer))
            t2 = asyncio.create_task(pump(up_reader, writer))
            _, pending = await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
            for t in pending:
                t.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        except Exception as e:
            log("proxy connect error:", host, port, e)
            if up_writer is None:
                try:
                    writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    await writer.drain()
                except Exception:
                    pass
        finally:
            close_writer(up_writer)

    async def handle_proxy(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        up_writer: asyncio.StreamWriter | None = None
        back: asyncio.Task | None = None
        try:
            head = await read_head(reader)
            if not head:
                return
            first, headers = parse_head(head)
            parts = first.split(" ", 2)
            if len(parts) != 3:
                writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await writer.drain()
                return
            method, target, version = parts
            if method.upper() == "CONNECT":
                await self.handle_connect(writer, reader, target)
                return
            url = urllib.parse.urlsplit(target)
            if url.scheme.lower() != "http" or not url.hostname:
                msg = b"sbx egress blocked: plain HTTP proxy requests require http:// to an allowlisted CIDR\n"
                writer.write(
                    f"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {len(msg)}\r\nConnection: close\r\n\r\n".encode()
                    + msg
                )
                await writer.drain()
                return
            port = url.port or 80
            up_host, up_port, err = await self.resolve_allowed(url.hostname.lower(), port, require_tls_for_domain=True)
            if err:
                msg = f"sbx egress blocked: {err}\n".encode()
                writer.write(
                    f"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {len(msg)}\r\nConnection: close\r\n\r\n".encode()
                    + msg
                )
                await writer.drain()
                return
            up_reader, up_writer = await asyncio.open_connection(up_host, up_port, limit=HEAD_LIMIT)
            back = asyncio.create_task(pump(up_reader, writer))
            origin_path = (url.path or "/") + (f"?{url.query}" if url.query else "")
            hop = {"proxy-connection", "proxy-authorization", "connection"}
            out_headers = [(k, v) for k, v in headers if k.lower() not in hop]
            out_headers.append(("Connection", "close"))
            raw_head = "\r\n".join([f"{method} {origin_path} {version}", *(f"{k}: {v}" for k, v in out_headers), "", ""]).encode("latin-1")
            up_writer.write(raw_head)
            await up_writer.drain()
            te = (get_header(headers, "Transfer-Encoding") or "").lower()
            cl = get_header(headers, "Content-Length")
            if "chunked" in te:
                await copy_chunked(reader, up_writer)
            elif cl:
                await copy_exactly(reader, up_writer, int(cl))
            await back
        except Exception as e:
            log("proxy error:", e)
        finally:
            if back is not None:
                back.cancel()
            close_writer(up_writer)
            close_writer(writer)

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
    servers: list[asyncio.Server] = []
    if proxy.routes or not proxy.allow_only:
        assert proxy.base is not None
        tls_server = await asyncio.start_server(proxy.handle, listen, proxy.port, ssl=proxy.base, limit=HEAD_LIMIT)
        proxy.port = tls_server.sockets[0].getsockname()[1]
        servers.append(tls_server)
    if proxy.allow_only:
        proxy_server = await asyncio.start_server(proxy.handle_proxy, listen, proxy.proxy_port, limit=HEAD_LIMIT)
        proxy.proxy_port = proxy_server.sockets[0].getsockname()[1]
        servers.append(proxy_server)
    if cfg.get("ready_file"):
        with open(cfg["ready_file"], "w") as f:
            f.write(f"{proxy.port} {proxy.proxy_port}\n")
    log("egress ready", listen, proxy.port, proxy.proxy_port, list(proxy.routes), "allow_only=" + str(proxy.allow_only))
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: egress.py <config.json>")
    asyncio.run(run_egress(sys.argv[1]))
