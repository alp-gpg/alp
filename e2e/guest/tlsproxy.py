#!/usr/bin/env python3
"""TLS in front of Dovecot: Mail connects with SSL to 127.0.0.1:1993, this
forwards to Dovecot's plaintext IMAP on 127.0.0.1:1143. Dovecot's own TLS
proxying (imap-login) drops every session right after login on macOS
(Homebrew 2.4.5).

usage: tlsproxy.py <cert> <key>
"""
import asyncio, ssl, sys


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


async def handle(client_reader, client_writer):
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", 1143)
    except OSError:
        client_writer.close()
        return
    await asyncio.gather(pipe(client_reader, writer), pipe(reader, client_writer), return_exceptions=True)


async def main():
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(sys.argv[1], sys.argv[2])
    server = await asyncio.start_server(handle, "127.0.0.1", 1993, ssl=ctx)
    async with server:
        await server.serve_forever()


asyncio.run(main())
