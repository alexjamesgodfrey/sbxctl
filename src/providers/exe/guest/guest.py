"""What the exe.dev provider runs inside its VMs. One file, by role:

  guest.py agent CONFIG       in a sandbox VM
  guest.py relay CONFIG       in a sidecar VM
  guest.py identity URL FILE  in a sidecar VM
  guest.py pause URL VM       in a sandbox VM

An exe.dev VM has no private network to other VMs and no outbound proxy that rewrites requests to
a real hostname. What it has are integrations: HTTPS endpoints named <name>.int.exe.xyz that only
the VMs they are attached to can call, where exe.dev adds a secret (a header, or its proof of
which VM is calling) outside the VM. The agent makes those look like what a sandbox expects:

- egress header rules: the sandbox resolves a rule's domain (github.com) to the agent, which ends
  TLS with a certificate authority that exists only in this VM and passes each request on to the
  integration that adds the rule's headers. Nothing secret is here: the CA can only fool this VM.
- sidecars: the sandbox resolves a sidecar's name (edge) to the agent, which carries each TCP
  connection as one WebSocket through the integration that reaches the sidecar's VM. There the
  relay hands it to the sidecar's port, after checking which VM it came from.

`identity` keeps a sidecar's identity token (short-lived, from exe.dev) fresh in a file. `pause`
asks exe.dev to pause a VM, through an integration that holds a key for nothing else: how a
sandbox ends its own instance.

Standard library only: it runs on whatever Python the sandbox image has.
"""

import asyncio
import base64
import hashlib
import json
import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

CHUNK = 1 << 16
HEAD_LIMIT = 1 << 17


def log(*parts):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), *parts, flush=True)


# ---------------------------------------------------------------- HTTP heads


async def read_head(reader):
    """One HTTP head, as bytes including its blank line; b"" when the peer closed first."""
    try:
        return await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError as e:
        if e.partial:
            raise ValueError("connection closed inside an HTTP head")
        return b""
    except asyncio.LimitOverrunError:
        raise ValueError("HTTP head too long")


def parse_head(head):
    """(first line, [(name, value)]) of a head. Names keep their case."""
    lines = head[:-4].decode("latin-1").split("\r\n")
    headers = []
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers.append((name.strip(), value.strip()))
    return lines[0], headers


def header(headers, name):
    name = name.lower()
    for key, value in headers:
        if key.lower() == name:
            return value
    return None


async def pump(reader, writer):
    """Copy until the reader ends."""
    try:
        while True:
            data = await reader.read(CHUNK)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, ssl.SSLError, OSError, asyncio.CancelledError):
        pass


async def copy_exactly(reader, writer, count):
    while count > 0:
        data = await reader.read(min(CHUNK, count))
        if not data:
            raise ValueError("connection closed inside a request body")
        writer.write(data)
        await writer.drain()
        count -= len(data)


async def copy_chunked(reader, writer):
    """A chunked body, passed on as it is."""
    while True:
        line = await reader.readline()
        if not line:
            raise ValueError("connection closed inside a chunked body")
        writer.write(line)
        size = int(line.split(b";")[0].strip() or b"0", 16)
        if size == 0:
            # Trailers, up to the blank line.
            while True:
                trailer = await reader.readline()
                writer.write(trailer)
                if trailer in (b"\r\n", b"\n", b""):
                    break
            await writer.drain()
            return
        await copy_exactly(reader, writer, size + 2)


def close(writer):
    try:
        writer.close()
    except Exception:
        pass


def set_nodelay(writer):
    try:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


# ---------------------------------------------------------------- the sandbox's own CA


def openssl(*args, stdin=None):
    done = subprocess.run(["openssl", *args], input=stdin, capture_output=True)
    if done.returncode != 0:
        raise RuntimeError(f"openssl {args[0]}: {done.stderr.decode(errors='replace').strip()[-300:]}")
    return done.stdout


def ensure_ca(directory):
    """A certificate authority of this VM's own, trusted by this VM only. Made once."""
    os.makedirs(os.path.join(directory, "certs"), mode=0o700, exist_ok=True)
    key, cert = os.path.join(directory, "ca.key"), os.path.join(directory, "ca.crt")
    if not (os.path.exists(key) and os.path.exists(cert)):
        openssl(
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key, "-out", cert,
            "-days", "3650", "-subj", "/CN=sbx forwarder (this sandbox only)",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign",
        )
        os.chmod(key, 0o600)
    trusted = os.environ.get("SBX_EXE_TRUSTED_CA", "/usr/local/share/ca-certificates/sbx-exe.crt")
    mine = open(cert, "rb").read()
    if not os.path.exists(trusted) or open(trusted, "rb").read() != mine:
        os.makedirs(os.path.dirname(trusted), exist_ok=True)
        with open(trusted, "wb") as f:
            f.write(mine)
        subprocess.run(["update-ca-certificates"], capture_output=True)
        log("trusted this sandbox's forwarder CA")
    return key, cert


def certificate_for(directory, ca_key, ca_cert, host):
    """A certificate for one intercepted host, signed by the VM's CA. Kept between boots.

    With key identifiers, which Python 3.13 and later require of a chain (VERIFY_X509_STRICT).
    The "-2" in its name leaves the ones made without them behind, to be made again."""
    safe = hashlib.sha256(host.encode()).hexdigest()[:24] + "-2"
    key, cert = os.path.join(directory, "certs", safe + ".key"), os.path.join(directory, "certs", safe + ".crt")
    if not (os.path.exists(key) and os.path.exists(cert)):
        request = openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key, "-subj", f"/CN={host[:60]}")
        extensions = os.path.join(directory, "certs", safe + ".ext")
        with open(extensions, "w") as f:
            f.write(
                f"subjectAltName=DNS:{host}\n"
                "basicConstraints=CA:FALSE\n"
                "keyUsage=digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\n"
                "subjectKeyIdentifier=hash\n"
                "authorityKeyIdentifier=keyid,issuer\n"
            )
        signed = openssl("x509", "-req", "-CA", ca_cert, "-CAkey", ca_key, "-CAcreateserial", "-days", "825", "-extfile", extensions, stdin=request)
        with open(cert, "wb") as f:
            f.write(signed)
        os.chmod(key, 0o600)
    return key, cert


# ---------------------------------------------------------------- agent: egress rules


def client_context():
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    return context


class Intercept:
    """HTTPS for the rules' domains, ended here and passed on to each rule's integration."""

    def __init__(self, routes, directory):
        self.routes = {host.lower(): upstream for host, upstream in routes.items()}
        ca_key, ca_cert = ensure_ca(directory)
        self.contexts = {}
        for host in self.routes:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*reversed(certificate_for(directory, ca_key, ca_cert, host)))
            # HTTP/1.1 only: each request's head is rewritten, which HTTP/2 framing would hide.
            context.set_alpn_protocols(["http/1.1"])
            self.contexts[host] = context
        self.base = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.base.load_cert_chain(*reversed(certificate_for(directory, ca_key, ca_cert, "localhost")))
        self.base.set_alpn_protocols(["http/1.1"])
        self.base.sni_callback = self.sni
        self.upstream = client_context()

    def sni(self, sslobj, name, _context):
        context = self.contexts.get((name or "").lower())
        if context is not None:
            sslobj.context = context

    async def handle(self, reader, writer):
        set_nodelay(writer)
        up_writer = None
        up_host = None
        back = None
        in_flight = False
        try:
            while True:
                if back is None:
                    head = await read_head(reader)
                else:
                    # Between requests: the integration may hang up first, and then so do we,
                    # rather than send the next request into a closed connection.
                    asking = asyncio.ensure_future(read_head(reader))
                    await asyncio.wait([asking, back], return_when=asyncio.FIRST_COMPLETED)
                    if not asking.done():
                        asking.cancel()
                        break
                    head = asking.result()
                if not head:
                    break
                first, headers = parse_head(head)
                host = (header(headers, "Host") or "").split(":")[0].lower()
                upstream = self.routes.get(host)
                if upstream is None or (up_host is not None and upstream != up_host):
                    writer.write(b"HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    await writer.drain()
                    break
                if up_writer is None:
                    up_reader, up_writer = await asyncio.open_connection(upstream, 443, ssl=self.upstream, server_hostname=upstream, limit=HEAD_LIMIT)
                    set_nodelay(up_writer)
                    up_host = upstream
                    back = asyncio.ensure_future(pump(up_reader, writer))
                # The integration is found by its own name; it sets the real one again on the way out.
                out = [first] + [f"{k}: {upstream if k.lower() == 'host' else v}" for k, v in headers]
                in_flight = True
                up_writer.write(("\r\n".join(out) + "\r\n\r\n").encode("latin-1"))
                await up_writer.drain()
                if header(headers, "Upgrade"):
                    # From here on it is the application's own protocol, both ways.
                    await asyncio.wait([asyncio.ensure_future(pump(reader, up_writer)), back], return_when=asyncio.FIRST_COMPLETED)
                    in_flight = False
                    break
                if "chunked" in (header(headers, "Transfer-Encoding") or "").lower():
                    await copy_chunked(reader, up_writer)
                else:
                    cl = int(header(headers, "Content-Length") or 0)
                    if cl < 0:
                        raise ValueError("negative Content-Length")
                    await copy_exactly(reader, up_writer, cl)
                in_flight = False
                if back.done():
                    break
        except (ValueError, ConnectionError, ssl.SSLError, OSError) as e:
            log("intercept:", repr(e)[:200])
        finally:
            if back is not None and not back.done():
                if in_flight:
                    try:
                        await asyncio.wait_for(back, 10)
                    except Exception:
                        back.cancel()
                else:
                    back.cancel()
            if up_writer is not None:
                close(up_writer)
            close(writer)


# ---------------------------------------------------------------- WebSocket framing

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def frame(payload, opcode=2, masked=False):
    """One WebSocket frame. A client's frames are masked; the key here is zeros, which leaves the
    bytes as they are: both ends are ours, and what is carried is already TLS."""
    n = len(payload)
    mask_bit = 0x80 if masked else 0
    if n < 126:
        head = bytes([0x80 | opcode, mask_bit | n])
    elif n < 1 << 16:
        head = bytes([0x80 | opcode, mask_bit | 126]) + n.to_bytes(2, "big")
    else:
        head = bytes([0x80 | opcode, mask_bit | 127]) + n.to_bytes(8, "big")
    return head + (b"\0\0\0\0" if masked else b"") + payload


def unmask(payload, key):
    if key == b"\0\0\0\0" or not payload:
        return payload
    n = len(payload)
    repeated = (key * (n // 4 + 1))[:n]
    return (int.from_bytes(payload, "little") ^ int.from_bytes(repeated, "little")).to_bytes(n, "little")


async def ws_to_stream(reader, writer, ws_writer, masked_replies):
    """Frames from a WebSocket, written to a stream as plain bytes, until it closes."""
    try:
        while True:
            two = await reader.readexactly(2)
            opcode, length = two[0] & 0x0F, two[1] & 0x7F
            if length == 126:
                length = int.from_bytes(await reader.readexactly(2), "big")
            elif length == 127:
                length = int.from_bytes(await reader.readexactly(8), "big")
            if length > 64 * 1024 * 1024:
                break
            key = await reader.readexactly(4) if two[1] & 0x80 else None
            payload = await reader.readexactly(length) if length else b""
            if key is not None:
                payload = unmask(payload, key)
            if opcode in (0, 1, 2):
                writer.write(payload)
                await writer.drain()
            elif opcode == 9:
                ws_writer.write(frame(payload, 10, masked_replies))
                await ws_writer.drain()
            elif opcode == 8:
                break
    except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError, OSError, asyncio.CancelledError):
        pass


async def stream_to_ws(reader, ws_writer, masked):
    """Bytes from a stream, sent as binary frames, until it ends."""
    try:
        while True:
            data = await reader.read(CHUNK)
            if not data:
                break
            ws_writer.write(frame(data, 2, masked))
            await ws_writer.drain()
        ws_writer.write(frame(b"", 8, masked))
        await ws_writer.drain()
    except (ConnectionError, ssl.SSLError, OSError, asyncio.CancelledError):
        pass


async def both(first, second):
    """Run two copies until either ends, then stop the other."""
    tasks = [asyncio.ensure_future(first), asyncio.ensure_future(second)]
    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for task in tasks:
        if not task.done():
            task.cancel()


# ---------------------------------------------------------------- agent: sidecars


class Tunnel:
    """A sidecar's port, as a local one: each connection becomes a WebSocket to its relay."""

    def __init__(self, peer, port):
        self.peer, self.port = peer, port
        self.context = client_context()

    async def handle(self, reader, writer):
        set_nodelay(writer)
        up_writer = None
        try:
            up_reader, up_writer = await asyncio.open_connection(self.peer, 443, ssl=self.context, server_hostname=self.peer, limit=HEAD_LIMIT)
            set_nodelay(up_writer)
            key = base64.b64encode(os.urandom(16)).decode()
            up_writer.write(
                (
                    f"GET /tcp/{self.port} HTTP/1.1\r\nHost: {self.peer}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                ).encode()
            )
            await up_writer.drain()
            head = await read_head(up_reader)
            first = head.split(b"\r\n", 1)[0].decode("latin-1") if head else "no answer"
            if " 101" not in first:
                log(f"tunnel to {self.peer} port {self.port} refused: {first}")
                return
            await both(stream_to_ws(reader, up_writer, True), ws_to_stream(up_reader, writer, up_writer, True))
        except (ValueError, ConnectionError, ssl.SSLError, OSError) as e:
            log(f"tunnel to {self.peer} port {self.port}:", repr(e)[:200])
        finally:
            if up_writer is not None:
                close(up_writer)
            close(writer)


async def _probe_healthz(peer):
    loop = asyncio.get_event_loop()
    ctx = client_context()
    url = f"https://{peer}/healthz"

    def once():
        with urllib.request.urlopen(url, timeout=10, context=ctx) as resp:
            resp.read()
            return resp.status

    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            code = await loop.run_in_executor(None, once)
            if code < 500:
                return True
        except Exception:
            pass
        await asyncio.sleep(0.1)
    return False


async def agent(config):
    servers = []
    routes = (config.get("intercept") or {}).get("routes") or {}
    if routes:
        intercept = Intercept(routes, config.get("ca", "/var/lib/sbx-exe/ca"))
        servers.append(await asyncio.start_server(intercept.handle, config["intercept"]["listen"], 443, ssl=intercept.base, limit=HEAD_LIMIT))
        log("intercepting", ", ".join(sorted(routes)))
    tunnels = config.get("tunnels") or []

    async def start_tunnels():
        for tunnel in tunnels:
            for port in tunnel["ports"]:
                servers.append(await asyncio.start_server(Tunnel(tunnel["peer"], port).handle, tunnel["listen"], port, limit=HEAD_LIMIT))
            log(f"sidecar {tunnel['name']} at {tunnel['listen']} ports {tunnel['ports']}")

    # The sidecars' VMs may still be coming up: the sandbox boots meanwhile, and their ports open
    # here once they answer.
    if tunnels:
        ready = config.get("ready")
        if ready:
            open(ready, "w").close()

        async def bind_when_up():
            peers = sorted({t["peer"] for t in tunnels})
            results = await asyncio.gather(*(_probe_healthz(p) for p in peers))
            if all(results):
                await start_tunnels()
                if config.get("tunnelsReady"):
                    open(config["tunnelsReady"], "w").close()
            else:
                log("sidecar healthz timed out; not binding tunnels")

        asyncio.ensure_future(bind_when_up())
    else:
        await start_tunnels()
        ready = config.get("ready")
        if ready:
            open(ready, "w").close()
    await asyncio.Event().wait()


# ---------------------------------------------------------------- relay (sidecar VM)


class Relay:
    """In a sidecar's VM, behind exe.dev's proxy: WebSockets from the sandbox's VM, each handed
    to one of the sidecar's ports on loopback. exe.dev says which VM is calling, in a header the
    caller can't set."""

    def __init__(self, config):
        self.allow = config["allow"]
        self.ports = set(config["ports"])

    async def handle(self, reader, writer):
        set_nodelay(writer)
        local_writer = None
        try:
            head = await read_head(reader)
            if not head:
                return
            first, headers = parse_head(head)
            path = first.split(" ")[1] if first.count(" ") >= 2 else ""
            source = header(headers, "X-Exedev-Source-Vm") or ""

            def answer(status, text):
                body = (text + "\n").encode()
                writer.write(f"HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)

            if source != self.allow:
                answer("403 Forbidden", "sbx relay: only this sidecar's own sandbox may call it")
                await writer.drain()
                return
            if path == "/healthz":
                answer("200 OK", "ok")
                await writer.drain()
                return
            port = int(path[5:]) if path.startswith("/tcp/") and path[5:].isdigit() else None
            key = header(headers, "Sec-WebSocket-Key")
            if port not in self.ports or not key or (header(headers, "Upgrade") or "").lower() != "websocket":
                answer("404 Not Found", "sbx relay: not a port of this sidecar")
                await writer.drain()
                return
            try:
                local_reader, local_writer = await asyncio.open_connection("127.0.0.1", port, limit=HEAD_LIMIT)
                set_nodelay(local_writer)
            except OSError as e:
                answer("502 Bad Gateway", f"sbx relay: the sidecar is not listening on port {port} ({e})")
                await writer.drain()
                return
            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
            writer.write(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode())
            await writer.drain()
            await both(ws_to_stream(reader, local_writer, writer, False), stream_to_ws(local_reader, writer, False))
        except (ValueError, ConnectionError, OSError) as e:
            log("relay:", repr(e)[:200])
        finally:
            if local_writer is not None:
                close(local_writer)
            close(writer)


async def relay(config):
    server = await asyncio.start_server(Relay(config).handle, "0.0.0.0", config.get("listen", 8000), limit=HEAD_LIMIT)
    log(f"relay for {config['allow']}: ports {sorted(config['ports'])}")
    async with server:
        await server.serve_forever()


# ---------------------------------------------------------------- identity, pause


def identity(url, path):
    """Keep the identity token exe.dev gives this VM fresh in a file. It lives five minutes."""
    while True:
        try:
            with urllib.request.urlopen(url, timeout=20) as response:
                token = json.load(response)["token"]
            temporary = path + ".new"
            with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
                f.write(token)
            os.replace(temporary, path)
            time.sleep(90)
        except Exception as e:  # noqa: BLE001
            log("identity token:", repr(e)[:200])
            time.sleep(3)


def pause(url, vm):
    """Ask exe.dev to pause a VM. 0: done, or nothing to do. 1: worth another try."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=f"pause {vm}".encode(), method="POST"), timeout=60) as response:
            response.read()
        return 0
    except urllib.error.HTTPError as e:
        text = e.read().decode(errors="replace")[:300]
        log(f"pause {vm}: HTTP {e.code} {text}")
        # Gone or paused already: there is nothing left to do.
        return 0 if e.code == 422 and ("not found" in text or "paused" in text or "not running" in text) else 1
    except Exception as e:  # noqa: BLE001
        log(f"pause {vm}:", repr(e)[:200])
        return 1


def main(argv):
    role = argv[1] if len(argv) > 1 else ""
    if role in ("agent", "relay") and len(argv) == 3:
        with open(argv[2]) as f:
            config = json.load(f)
        asyncio.run(agent(config) if role == "agent" else relay(config))
    elif role == "identity" and len(argv) == 4:
        identity(argv[2], argv[3])
    elif role == "pause" and len(argv) == 4:
        sys.exit(pause(argv[2], argv[3]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
