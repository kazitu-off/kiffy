"""Regression checks for the CLI handshake and embedded server."""
import asyncio
import base64
import hashlib
import unittest

from desktop import Host
from kiffy_client import KiffyClient
from kiffy_server import KiffyServer, WSPeer


class ClientTests(unittest.IsolatedAsyncioTestCase):
    async def exchange(self, psk=None):
        server = KiffyServer(host="127.0.0.1", port=0, psk=psk)
        if psk:
            try:
                from cryptography.fernet import Fernet
            except ImportError:
                self.skipTest("cryptography is optional")
            key = hashlib.sha256((psk + "|" + server.nonce).encode()).digest()
            server.cipher = Fernet(base64.urlsafe_b64encode(key))
        listener = await asyncio.start_server(server.handle_conn, server.host, 0)
        async with listener:
            port = listener.sockets[0].getsockname()[1]
            client = KiffyClient(server.host, port, psk)
            client.name = "TestCLI"
            try:
                self.assertTrue(await asyncio.wait_for(client.connect(), 3))
                await client.send({"t": "ping", "ts": 123})
                for _ in range(5):
                    frame = await asyncio.wait_for(client.recv(), 2)
                    if frame and frame["t"] == "pong":
                        self.assertEqual(frame["ts"], 123)
                        break
                else:
                    self.fail("No pong")
                if psk:
                    peer = WSPeer(server, None, client.writer)
                    peer.enc = True
                    token = client.cipher.encrypt(b'{"t":"ping"}')
                    self.assertEqual(peer._decode(token), {"t": "ping"})
                    self.assertIsNone(peer._decode(b'{"t":"ping"}'))
            finally:
                if client.writer:
                    client.writer.close()
                    await client.writer.wait_closed()

    async def test_plain(self):
        await self.exchange()

    async def test_psk(self):
        await self.exchange("test-key")

    def test_host_settings(self):
        host = Host()
        self.assertIn("error", host.start(0, "test"))
        self.assertIn("error", host.start(8888, ""))
        host.stop()


if __name__ == "__main__":
    unittest.main()
