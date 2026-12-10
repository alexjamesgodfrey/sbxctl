"""sbx gateway forwarder: each published port, on this sandbox's own address, to the app behind it.

The control plane serves published ports through the provider's proxy (a connect token), and that
proxy reaches the sandbox at its own address, not at loopback, where apps such as dev servers
listen. So for each port this listens on a port of the gateway's own (not the app's, which the app
may want on every address, whenever it starts) and passes each connection on to 127.0.0.1.
Connections to the app come from loopback, so they count as the port being in use, as one through
ssh's forward does.
"""

import asyncio
import os
import socket


def ports():
    """SBX_GATEWAY_PORTS: "listen:local" pairs, where `local` is where the app listens on loopback."""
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
    for port, local in ports():
        try:
            servers.append(await asyncio.start_server(handler(local), "0.0.0.0", port, family=socket.AF_INET))
            print(f"{port} to 127.0.0.1:{local}", flush=True)
        except OSError as e:
            print(f"{port}: not forwarded ({e.strerror})", flush=True)
    if not servers:
        return
    await asyncio.gather(*(server.serve_forever() for server in servers))


asyncio.run(main())
