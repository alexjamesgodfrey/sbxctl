"""sbx gateway forwarder: the control plane's requests, on one port of this sandbox, to the apps on loopback.

The control plane serves published ports through the provider's proxy, which reaches the sandbox at
its own address, not at loopback, where apps such as dev servers listen. This listens on one port
(9933) on every address and passes each request on to the app it names, on 127.0.0.1, as if it
were opened there. Anything else in the provider's network can reach this port too, so:

- every request carries X-Sbx-Gateway, the sandbox's own secret, or is refused (403);
  what the forwarder refuses or cannot reach says why in X-Sbx-Gateway-Error;
- every request names its app's published port in X-Sbx-Port, one of SBX_GATEWAY_PORTS (else 400):
  no other loopback port is reached. Requests on one connection go to one app connection, in
  order; one for another port waits for the earlier answers, then goes on a new one;
- the app is shown Host 127.0.0.1:<port> and none of the provider's identity headers, which name
  the account that owns the sandbox, not the visitor. X-Sbx-User, set by the gateway, says who;
- a public request (a public profile's: X-Sbx-Host, set by the gateway) is shown as it was opened
  instead: Host is the public host, Authorization the client's (X-Sbx-Authorization, since the
  provider's way in may take Authorization for itself), and X-Forwarded-Host, -Proto (https),
  -Port (443) and -For (X-Sbx-Forwarded-For, the client's address) are the gateway's, never what
  came with the request.

Only what the client sends is read (the request head, and the body to find where it ends); the
app's answers are passed back as they come. A WebSocket's upgrade is passed on, then both ways as
they are. Connections to the app come from loopback, so they count as the port being in use.
"""

import asyncio
import hmac
import os
import socket

LISTEN = 9933
HEAD_LIMIT = 64 * 1024
PROBE = b"/__sbx/forwarder"
REMOVED = {
    b"host",
    b"x-sbx-gateway",
    b"x-sbx-bridge-auth",
    b"x-sbx-port",
    b"x-sbx-host",
    b"x-sbx-authorization",
    b"x-sbx-forwarded-for",
    b"authorization",
    b"x-exedev-authorization",
    b"x-verified-user-data",
    b"x-exedev-email",
    b"x-exedev-userid",
    b"x-exedev-token-ctx",
}


def outgoing(headers, local):
    """The header lines the app is sent, Host first."""
    kept = [(lower, name, value) for lower, name, value in headers if lower not in REMOVED]
    public = one(headers, b"x-sbx-host")
    if public is None:
        return [b"Host: 127.0.0.1:%d" % local, *(b"%s: %s" % (name, value) for _, name, value in kept)]
    lines = [b"Host: " + public]
    lines += [b"%s: %s" % (name, value) for lower, name, value in kept if not lower.startswith(b"x-forwarded-") and lower not in (b"forwarded", b"x-real-ip")]
    authorization = one(headers, b"x-sbx-authorization")
    if authorization is not None:
        lines.append(b"Authorization: " + authorization)
    lines += [b"X-Forwarded-Host: " + public, b"X-Forwarded-Proto: https", b"X-Forwarded-Port: 443"]
    client = one(headers, b"x-sbx-forwarded-for")
    if client is not None:
        lines.append(b"X-Forwarded-For: " + client)
    return lines


def published():
    """SBX_GATEWAY_PORTS: "port:local" pairs, where `local` is where the app listens on loopback."""
    out = {}
    for entry in os.environ.get("SBX_GATEWAY_PORTS", "").split():
        port, _, local = entry.partition(":")
        if port.isdigit():
            out[port.encode()] = int(local) if local.isdigit() else int(port)
    return out


PORTS = published()
SECRET = os.environ.get("SBX_GATEWAY_SECRET", "").encode()


class Refused(Exception):
    def __init__(self, status, text, error=None):
        super().__init__(text)
        self.status, self.text, self.error = status, text, error


REASONS = {204: "No Content", 400: "Bad Request", 403: "Forbidden", 431: "Request Header Fields Too Large", 502: "Bad Gateway"}


async def answer(writer, status, text="", extra=()):
    body = (text + "\n").encode() if text else b""
    head = [f"HTTP/1.1 {status} {REASONS[status]}", "Connection: close", "Cache-Control: no-store", *extra]
    if body:
        head += ["Content-Type: text/plain; charset=utf-8", f"Content-Length: {len(body)}"]
    writer.write(("\r\n".join(head) + "\r\n\r\n").encode() + body)
    try:
        await writer.drain()
    except Exception:
        pass


async def read_head(reader):
    """A request's line and headers; None at the end of the connection."""
    try:
        raw = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError as e:
        if e.partial.strip():
            raise Refused(400, "the request ended before its headers did")
        return None
    except asyncio.LimitOverrunError:
        raise Refused(431, "the request's headers are larger than 64 KiB")
    lines = raw[:-4].split(b"\r\n")
    parts = lines[0].split(b" ")
    if len(parts) != 3 or not parts[2].startswith(b"HTTP/1."):
        raise Refused(400, "not an HTTP/1.1 request")
    headers = []
    for line in lines[1:]:
        name, colon, value = line.partition(b":")
        if not colon or not name or name != name.strip() or line[:1] in (b" ", b"\t"):
            raise Refused(400, "a header line is malformed")
        headers.append((name.lower(), name, value.strip()))
    return lines[0], parts[1], headers


def one(headers, name):
    found = [value for lower, _, value in headers if lower == name]
    return found[0] if found else None


def framing(headers):
    """How the body ends: ("chunked", 0) or ("length", n)."""
    te = [value for lower, _, value in headers if lower == b"transfer-encoding"]
    lengths = {value for lower, _, value in headers if lower == b"content-length"}
    if te:
        if lengths:
            raise Refused(400, "a request has both Transfer-Encoding and Content-Length")
        if b",".join(te).split(b",")[-1].strip().lower() != b"chunked":
            raise Refused(400, "a request's Transfer-Encoding does not end in chunked")
        return "chunked", 0
    if len(lengths) > 1 or (lengths and not next(iter(lengths)).isdigit()):
        raise Refused(400, "a request's Content-Length is not one number")
    return "length", int(next(iter(lengths))) if lengths else 0


async def copy(reader, writer, n):
    while n > 0:
        data = await reader.read(min(n, 1 << 16))
        if not data:
            raise ConnectionError("the request's body ended early")
        writer.write(data)
        await writer.drain()
        n -= len(data)


async def copy_chunked(reader, writer):
    while True:
        line = await reader.readuntil(b"\r\n")
        writer.write(line)
        size = int(line.split(b";")[0].strip() or b"x", 16)
        if size == 0:
            while True:  # trailers, up to the empty line
                line = await reader.readuntil(b"\r\n")
                writer.write(line)
                if line == b"\r\n":
                    await writer.drain()
                    return
        await copy(reader, writer, size + 2)


async def pipe(reader, writer, close=lambda: True):
    try:
        while data := await reader.read(1 << 16):
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            if close():
                writer.close()
        except Exception:
            pass


async def finish(app):
    """The app is told no more requests come, and given a moment to finish its answers."""
    try:
        app[1].write_eof()
    except Exception:
        pass
    await asyncio.wait([app[2]], timeout=10)
    app[1].close()


async def handle(reader, writer):
    app = None  # (published port, app's writer, the task passing its answers back)
    holding = []  # While the app finishes its answers before this one's, the client stays open.

    async def done_with_app():
        holding.append(True)
        await finish(app)
        holding.clear()
    try:
        while True:
            try:
                head = await read_head(reader)
                if head is None:
                    return
                line, target, headers = head
                if not SECRET or not hmac.compare_digest(one(headers, b"x-sbx-gateway") or b"", SECRET):
                    raise Refused(403, "not the gateway: a request here carries the sandbox's own X-Sbx-Gateway", "secret")
                if target.split(b"?")[0] == PROBE:
                    if app is not None:  # a connection the provider reuses: the app's answers first
                        await done_with_app()
                    return await answer(writer, 204, extra=["X-Sbx-Forwarder: ok"])
                port = one(headers, b"x-sbx-port") or b""
                if port not in PORTS:
                    raise Refused(400, f"X-Sbx-Port {port.decode(errors='replace') or '(none)'} is not a published port of this sandbox", "port")
                kind, length = framing(headers)
            except Refused as refused:
                if app is not None:
                    await done_with_app()
                return await answer(writer, refused.status, refused.text, [f"X-Sbx-Gateway-Error: {refused.error or 'request'}"])
            # A provider's proxy keeps its connections here for any request, so one may go on to
            # another port: its app's earlier answers first, then a connection to the other app.
            if app is not None and app[0] != port:
                await done_with_app()
                app = None
            if app is None:
                try:
                    app_reader, app_writer = await asyncio.open_connection("127.0.0.1", PORTS[port])
                except OSError:
                    return await answer(writer, 502, f"nothing listens on port {port.decode()} in the sandbox (127.0.0.1:{PORTS[port]})", ["X-Sbx-Gateway-Error: app-down"])
                app = (port, app_writer, asyncio.ensure_future(pipe(app_reader, writer, lambda: not holding)))
            app[1].write(b"\r\n".join([line, *outgoing(headers, PORTS[port])]) + b"\r\n\r\n")
            if one(headers, b"upgrade") is not None:
                await app[1].drain()
                await pipe(reader, app[1])
                await app[2]
                return
            if kind == "chunked":
                await copy_chunked(reader, app[1])
            else:
                await copy(reader, app[1], length)
            await app[1].drain()
    except Exception:
        pass
    finally:
        if app is not None:
            await finish(app)
        try:
            writer.close()
        except Exception:
            pass


async def main():
    server = await asyncio.start_server(handle, "0.0.0.0", int(os.environ.get("SBX_GATEWAY_LISTEN", LISTEN)), family=socket.AF_INET, limit=HEAD_LIMIT, reuse_address=True)
    print(f"{server.sockets[0].getsockname()[1]}: published ports {' '.join(f'{p.decode()}:{l}' for p, l in PORTS.items()) or 'none'}", flush=True)
    await server.serve_forever()


asyncio.run(main())
