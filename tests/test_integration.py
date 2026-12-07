"""Entegrasyon testleri: kütüphanesiz AES + gerçek anahtar dağıtım yöntemleri +
sunucu/istemci, sunucunun ölçüm kaydı ve eksik kütüphane durumu."""

import csv
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import crypto.key_exchange as key_exchange
from client.network import ChatClient
from common.protocol import Mode
from server.server import Server
from server.stats import load, summarize
from tests.test_server_client import RecordingListener

# Kütüphanesi kurulu olan gerçek yöntemler (kyber-py yoksa kyber atlanır)
REAL_METHODS = [m for m in ("rsa", "dh", "ecdh", "kyber") if m in key_exchange.available_methods()]


class IntegrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.servers = []
        self.clients = []

    def tearDown(self):
        for client in self.clients:
            client.close()
        for server in self.servers:
            server.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def start_server(self, aes_impl="lib", stats_file=None):
        server = Server("127.0.0.1", 0, os.path.join(self.tmp, f"server-{len(self.servers)}"),
                        aes_impl, log=lambda _: None, stats_file=stats_file)
        server.start()
        self.servers.append(server)
        return server

    def connect(self, server, name, method, aes_impl):
        listener = RecordingListener()
        client = ChatClient("127.0.0.1", server.port, name, Mode.SECURE, method, listener,
                            os.path.join(self.tmp, name), aes_impl)
        client.connect()
        self.clients.append(client)
        return client, listener

    def check_transfer(self, server, a_aes, b_aes, method):
        a, la = self.connect(server, f"a-{method}-{a_aes}", method, a_aes)
        b, lb = self.connect(server, f"b-{method}-{b_aes}", method, b_aes)
        la.next("info")

        msg_id = a.send_text("Kütüphanesiz AES ile merhaba!")
        self.assertEqual(lb.next("text")[2], "Kütüphanesiz AES ile merhaba!")
        self.assertEqual(la.next("ack")[1], msg_id)

        pdf = os.path.join(self.tmp, "belge.pdf")
        content = b"%PDF-1.4\n" + os.urandom(9000)
        with open(pdf, "wb") as f:
            f.write(content)
        b.send_file(pdf)
        _, _, path, ok = la.next("file")
        self.assertTrue(ok)
        with open(path, "rb") as f:
            self.assertEqual(f.read(), content)

        for client in (a, b):
            client.close()
        self.clients.clear()

    def test_manual_aes_with_real_methods(self):
        server = self.start_server("manual")
        for method in REAL_METHODS:
            with self.subTest(method=method):
                self.check_transfer(server, "manual", "manual", method)

    def test_manual_and_library_aes_interoperate(self):
        # İki gerçekleme aynı biçimi kullanır (IV || AES-128-CBC, PKCS#7);
        # sunucu ve istemciler farklı gerçekleme seçse de haberleşebilmeli.
        server = self.start_server("lib")
        self.check_transfer(server, "manual", "lib", "ecdh")

    def test_server_records_stats_csv(self):
        stats_file = os.path.join(self.tmp, "olcum.csv")
        server = self.start_server(stats_file=stats_file)
        for method in REAL_METHODS:
            for i in range(2):
                client, _ = self.connect(server, f"{method}-{i}", method, "lib")
                client.close()
                self.clients.clear()

        with open(stats_file, newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 2 * len(REAL_METHODS))
        self.assertEqual(list(rows[0]), list(Server.STATS_FIELDS))
        for row in rows:
            self.assertGreater(float(row["keygen_ms"]), 0)
            self.assertGreater(float(row["exchange_ms"]), 0)
            self.assertGreater(int(row["bytes_total"]), 0)

        summary = {r["method"]: r for r in summarize(load(stats_file), last=2)}
        self.assertEqual(set(summary), set(REAL_METHODS))
        self.assertTrue(all(r["n"] == 2 for r in summary.values()))


class MissingDependencyTest(unittest.TestCase):
    def test_method_with_missing_library_is_skipped(self):
        module_name = "crypto.key_exchange.kyber_kx"
        saved_registry = dict(key_exchange._REGISTRY)
        saved_unavailable = dict(key_exchange._UNAVAILABLE)
        saved_module = sys.modules.pop(module_name, None)
        try:
            key_exchange._REGISTRY.pop("kyber", None)
            # kyber-py kurulu değilmiş gibi davran (kurulu olsa bile)
            with mock.patch.dict(sys.modules, {"kyber_py": None, "kyber_py.ml_kem": None}):
                key_exchange._load_builtin_methods(("kyber_kx",))

            self.assertNotIn("kyber", key_exchange.available_methods())
            self.assertIn("kyber_py", key_exchange.unavailable_methods()["kyber"])
            with self.assertRaisesRegex(KeyError, "kullanılamıyor"):
                key_exchange.get_method("kyber")
            self.assertIn("rsa", key_exchange.available_methods())  # diğerleri etkilenmez
        finally:
            key_exchange._REGISTRY.clear()
            key_exchange._REGISTRY.update(saved_registry)
            key_exchange._UNAVAILABLE.clear()
            key_exchange._UNAVAILABLE.update(saved_unavailable)
            sys.modules.pop(module_name, None)
            if saved_module is not None:
                sys.modules[module_name] = saved_module

    def test_missing_method_file_is_ignored(self):
        key_exchange._load_builtin_methods(("boyle_bir_dosya_yok_kx",))
        self.assertNotIn("boyle_bir_dosya_yok", key_exchange.unavailable_methods())


if __name__ == "__main__":
    unittest.main()
