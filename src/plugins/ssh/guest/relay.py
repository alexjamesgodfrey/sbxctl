"""sbx ssh relay: carries SSH over WebSocket connections that the provider's proxy lets through.

The provider's HTTPS proxy turns away anyone without a connect token, so nobody reaches sshd
without first being let through by the provider. Each WebSocket that arrives here is one SSH
connection: its bytes go to sshd on loopback and back.
"""

import asyncio
import logging
import os

import websockets

PORT = int(os.environ.get("SBX_SSH_RELAY_PORT", "2222"))
# Where the provider's proxy puts what it verified about the client: the provider names it.
VERIFIED = os.environ.get("SBX_CONNECT_METADATA_HEADER") or "X-Verified-User-Data"
log = logging.getLogger("relay")
logging.basicConfig(level=logging.INFO, format="%(asctime)s relay %(message)s")


async def handle(ws):
    who = ws.request.headers.get(VERIFIED, "")
    reader, writer = await asyncio.open_connection("127.0.0.1", 22, limit=1 << 20)
    log.info("open %s", who)

    async def up():
        try:
            async for message in ws:
                writer.write(message if isinstance(message, bytes) else message.encode())
                if writer.transport.get_write_buffer_size() > 1 << 20:
                    await writer.drain()
        finally:
            writer.close()

    async def down():
        try:
            while data := await reader.read(1 << 18):
                await ws.send(data)
        finally:
            await ws.close()

    await asyncio.gather(up(), down(), return_exceptions=True)
    log.info("closed %s", who)


async def main():
    async with websockets.serve(handle, "0.0.0.0", PORT, max_size=None, compression=None, ping_interval=None, max_queue=None):
        await asyncio.Future()


asyncio.run(main())
