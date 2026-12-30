#!/usr/bin/env python3
"""Lightweight async TCP bridge exposing ikernel %lo macOS agents (127.0.0.1:17781/17782)
exclusively to the QEMU slirp host (10.0.2.2) on 10.0.2.15:{17781,17782}."""
import asyncio
import sys

BIND_IP = sys.argv[1] if len(sys.argv) > 1 else "10.0.2.15"
PORTS = [int(p) for p in (sys.argv[2:] or ["17781", "17782"])]
ALLOWED_PEERS = {"10.0.2.2", "127.0.0.1"}


async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def handle(port, client_reader, client_writer):
    peer = (client_writer.get_extra_info("peername") or ("", 0))[0]
    if peer not in ALLOWED_PEERS:
        client_writer.close()
        return
    try:
        srv_reader, srv_writer = await asyncio.open_connection("127.0.0.1", port)
    except Exception:
        client_writer.close()
        return
    await asyncio.gather(pipe(client_reader, srv_writer), pipe(srv_reader, client_writer), return_exceptions=True)


async def main():
    servers = []
    for p in PORTS:
        s = await asyncio.start_server(lambda r, w, port=p: handle(port, r, w), BIND_IP, p, reuse_address=True)
        servers.append(s)
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
