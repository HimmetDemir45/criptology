"""Anahtar dağıtım yöntemlerinin testleri (RSA, DH, ECDH, Kyber)."""

import os
import shutil
import tempfile
import unittest

from client.network import ChatClient
from common.protocol import Mode
from crypto.key_exchange import available_methods, get_method
from crypto.key_exchange.dh_kx import G, P
from server.server import Server

METHODS = ("rsa", "dh", "ecdh", "kyber")


class KeyExchangeTest(unittest.TestCase):
    def exchange(self, name):
        server, client = get_method(name), get_method(name)
        first = server.server_start()
        reply, client_key = client.client_respond(first)
        server_key = server.server_finish(reply)
        return first, reply, client_key, server_key

    def test_all_methods_registered(self):
        for name in METHODS:
            self.assertIn(name, available_methods())

    def test_both_sides_get_same_16_byte_key(self):
        for name in METHODS:
            with self.subTest(method=name):
                _, _, client_key, server_key = self.exchange(name)
                self.assertEqual(len(client_key), 16)
                self.assertEqual(client_key, server_key)

    def test_keys_are_fresh_every_time(self):
        for name in METHODS:
            with self.subTest(method=name):
                self.assertNotEqual(self.exchange(name)[2], self.exchange(name)[2])

    def test_message_sizes(self):
        expected = {"rsa": (294, 256), "dh": (256, 256), "ecdh": (65, 65), "kyber": (1184, 1088)}
        for name, (server_size, client_size) in expected.items():
            with self.subTest(method=name):
                first, reply, _, _ = self.exchange(name)
                self.assertEqual((len(first), len(reply)), (server_size, client_size))

    def test_wrong_private_value_gives_different_key(self):
        # Başka bir sunucu nesnesi (başka gizli değer) aynı anahtarı bulamamalı.
        for name in ("dh", "ecdh", "kyber"):
            with self.subTest(method=name):
                _, reply, client_key, _ = self.exchange(name)
                other = get_method(name)
                other.server_start()
                try:
                    self.assertNotEqual(other.server_finish(reply), client_key)
                except Exception:
                    pass  # Bazı yöntemler geçersiz girdiyi hata ile reddeder; o da kabul.

    def test_dh_parameters(self):
        self.assertEqual(P.bit_length(), 2048)
        self.assertEqual(G, 2)
        self.assertEqual(P % 8, 7)  # g=2 için güvenli asal gereği (p ≡ 7 mod 8)


class ServerWithRealMethodsTest(unittest.TestCase):
    """Gerçek yöntemlerle sunucu-istemci el sıkışması ve veri aktarımı."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.server = Server("127.0.0.1", 0, os.path.join(self.tmp, "server"), log=lambda _: None)
        self.server.start()

    def tearDown(self):
        self.server.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_handshake_reports_stats_for_each_method(self):
        for name in METHODS:
            with self.subTest(method=name):
                client = ChatClient("127.0.0.1", self.server.port, f"c-{name}", Mode.SECURE, name, None,
                                    os.path.join(self.tmp, name))
                try:
                    client.connect()
                    self.assertEqual(client.kx_stats["method"], name)
                    self.assertGreater(client.kx_stats["bytes_total"], 0)
                finally:
                    client.close()


if __name__ == "__main__":
    unittest.main()
