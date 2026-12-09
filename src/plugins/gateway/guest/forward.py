"""sbx gateway forwarder: each published port, on this sandbox's own address, to the app behind it.

The control plane serves published ports through the provider's proxy (a connect token), and that
proxy reaches the sandbox at its own address, not at loopback, where apps such as dev servers
listen. So for each port this listens on every address of the sandbox other than loopback, on the
same port number, and passes each connection on to 127.0.0.1. A port whose app already listens on
every address needs nothing: its bind fails here and it is left alone. Connections to the app come
from loopback, so they count as the port being in use, as one through ssh's forward does.
"""

import asyncio
import os
import socket
import subprocess


def addresses():
    try:
        found = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout.split()
    except Exception:
        found = []
    return [a for a in found if "." in a and not a.startswith("127.")]


def ports():
    """SBX_GATEWAY_PORTS: "port:local" pairs, where `local` is where the app listens on loopback."""
    out = []
    for entry in os.environ.get("SBX_GATEWAY_PORTS", "").split():
        port, _, local = entry.partition(":")
        if port.isdigit():
            out.append((int(port), int(local) if local.isdigit() else int(port)))
    return out


async def pipe(reader, writer):
    try:
        while data := await reader.read(1 << 16):
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


def handler(local):
    async def handle(reader, writer):
        try:
            app_reader, app_writer = await asyncio.open_connection("127.0.0.1", local)
        except OSError:
            writer.close()
            return
        await asyncio.gather(pipe(reader, app_writer), pipe(app_reader, writer))

    return handle


async def main():
    servers = []
    for address in addresses():
        for port, local in ports():
            try:
                servers.append(await asyncio.start_server(handler(local), address, port, family=socket.AF_INET))
                print(f"{address}:{port} to 127.0.0.1:{local}", flush=True)
            except OSError as e:
                print(f"{address}:{port}: left alone ({e.strerror})", flush=True)
    if not servers:
        return
    await asyncio.gather(*(server.serve_forever() for server in servers))


asyncio.run(main())
