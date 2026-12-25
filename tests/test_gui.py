"""Arayüz testleri — Yunus Özkan.

Gerçek sunucu ve iki pencere aynı süreçte açılır; pencereler ekrana çizilmez
(offscreen). PyQt6 kurulu değilse testler atlanır.
"""

import os
import shutil
import socket
import tempfile
import time
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PyQt6.QtWidgets import QApplication
    from client.gui.window import SENT, STATUS_COLUMN, UNFINISHED, ChatWindow, format_size
except ImportError as exc:
    raise unittest.SkipTest(f"PyQt6 kullanılamıyor: {exc}")

from common.protocol import Mode
from server.server import Server

TIMEOUT = 15


class GuiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.server_log = []
        self.server = Server("127.0.0.1", 0, os.path.join(self.tmp, "server"), log=self.server_log.append)
        self.server.start()
        self.windows = []

    def tearDown(self):
        for window in self.windows:
            window.close()
        self.server.stop()
        self.app.processEvents()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def wait(self, condition):
        """Koşul sağlanana kadar Qt olaylarını (sinyalleri) işler."""
        deadline = time.monotonic() + TIMEOUT
        while not condition():
            self.assertLess(time.monotonic(), deadline, "zaman aşımı")
            self.app.processEvents()
            time.sleep(0.005)

    def open_window(self, name, method=None, aes="lib"):
        window = ChatWindow(os.path.join(self.tmp, name))
        self.windows.append(window)
        window.port_spin.setValue(self.server.port)
        window.name_edit.setText(name)
        if method:
            window.mode_combo.setCurrentIndex(window.mode_combo.findData(Mode.SECURE))
            window.method_combo.setCurrentIndex(window.method_combo.findData(method))
            window.aes_combo.setCurrentIndex(window.aes_combo.findData(aes))
        return window

    def connect(self, *args, **kwargs):
        window = self.open_window(*args, **kwargs)
        window.connect_button.click()
        self.wait(window.send_button.isEnabled)
        # Sunucu "ready" işaretini WELCOME'dan sonra koyar; ondan önce bağlanan ikinci
        # istemci bu istemciye bildirilmez.
        self.wait(lambda: all(session.ready for session in self.server.sessions))
        return window

    @staticmethod
    def lines(window):
        return [window.messages.item(i).text() for i in range(window.messages.count())]

    def has_line(self, window, text):
        return any(text in line for line in self.lines(window))

    @staticmethod
    def status(window, row=0):
        item = window.files.item(row, STATUS_COLUMN)
        return item.text() if item else ""

    def make_pdf(self, size=20_000):
        path = os.path.join(self.tmp, "rapor.pdf")
        with open(path, "wb") as f:
            f.write(b"%PDF-1.4\n" + os.urandom(size))
        return path

    def exchange(self, a, b):
        self.wait(lambda: "bora" in a.details_label.text())
        a.text_edit.setText("Merhaba <b>Bora</b>, ığşçö")
        a.send_button.click()
        self.wait(lambda: self.has_line(b, "ali: Merhaba <b>Bora</b>, ığşçö"))
        self.wait(lambda: self.has_line(a, "ığşçö  ✓"))  # karşı taraf aldı (ACK)

        pdf = self.make_pdf()
        b.send_file(pdf)
        self.wait(lambda: "Teslim edildi" in self.status(b))
        self.wait(lambda: "Kaydedildi" in self.status(a))
        with open(pdf, "rb") as sent, open(os.path.join(self.tmp, "ali", "rapor.pdf"), "rb") as received:
            self.assertEqual(sent.read(), received.read())

    def test_insecure_mode(self):
        a = self.connect("ali")
        self.assertIn("güvensiz", a.state_label.text())
        self.exchange(a, self.connect("bora"))

    def test_secure_mode_with_both_aes(self):
        a = self.connect("ali", "ecdh", "manual")
        b = self.connect("bora", "rsa", "lib")
        self.assertIn("güvenli mod", a.state_label.text())
        self.assertIn("Anahtar değişimi", a.details_label.text())
        self.assertEqual(a.session.client.cipher.name, "aes-manual")
        self.exchange(a, b)

    def test_message_order_is_kept(self):
        a, b = self.connect("ali"), self.connect("bora")
        self.wait(lambda: "bora" in a.details_label.text())
        for i in range(20):
            a.text_edit.setText(f"mesaj {i}")
            a.send_button.click()
        self.wait(lambda: self.has_line(b, "mesaj 19"))
        received = [line.split("ali: ")[1] for line in self.lines(b) if "ali: " in line]
        self.assertEqual(received, [f"mesaj {i}" for i in range(20)])

    def test_method_only_selectable_in_secure_mode(self):
        window = self.open_window("ali")
        self.assertFalse(window.method_combo.isEnabled())
        window.mode_combo.setCurrentIndex(window.mode_combo.findData(Mode.SECURE))
        self.assertTrue(window.method_combo.isEnabled())

    def test_empty_name_is_rejected(self):
        window = self.open_window("")
        window.connect_button.click()
        self.assertIn("boş bırakılamaz", window.state_label.text())
        self.assertIsNone(window.session)

    def test_connection_error_is_shown(self):
        window = self.open_window("ali")
        with socket.socket() as unused:  # Kimsenin dinlemediği bir port bulur
            unused.bind(("127.0.0.1", 0))
            window.port_spin.setValue(unused.getsockname()[1])
        window.connect_button.click()
        self.wait(lambda: "Bağlanılamadı" in window.state_label.text())
        self.assertTrue(window.form.isEnabled())
        self.assertFalse(window.send_button.isEnabled())

    def test_third_client_sees_server_full(self):
        self.connect("ali"), self.connect("bora")
        third = self.open_window("can")
        third.connect_button.click()
        self.wait(lambda: "Sunucu dolu" in third.state_label.text())

    def test_disconnect_and_reconnect(self):
        window = self.connect("ali")
        window.connect_button.click()
        self.wait(lambda: window.connect_button.text() == "Bağlan")
        self.wait(lambda: not self.server.sessions)
        window.connect_button.click()
        self.wait(window.send_button.isEnabled)

    def test_no_peer(self):
        window = self.connect("ali")
        window.text_edit.setText("kimse var mı?")
        window.send_button.click()
        self.wait(lambda: self.has_line(window, "Karşı istemci bağlı değil"))
        self.assertFalse(self.has_line(window, "✓"))
        window.send_file(self.make_pdf())
        self.wait(lambda: self.status(window) == SENT)

    def test_peer_leaving_mid_transfer(self):
        a, b = self.connect("ali"), self.connect("bora")
        self.wait(lambda: "bora" in a.details_label.text())
        a.send_file(self.make_pdf(40_000_000))
        self.wait(lambda: self.status(b).startswith("%"))
        a.connect_button.click()
        self.wait(lambda: self.status(b) == UNFINISHED)
        self.wait(lambda: self.status(a) in (UNFINISHED, "Gönderilemedi"))

    def test_format_size(self):
        self.assertEqual([format_size(n) for n in (900, 2048, 3 * 1024 * 1024)], ["900 B", "2.0 KB", "3.0 MB"])


if __name__ == "__main__":
    unittest.main()
