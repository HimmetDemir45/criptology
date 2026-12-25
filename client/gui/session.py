"""ChatClient ile arayüz arasındaki köprü — Yunus Özkan.

Neden gerekli?
1. ChatClient'ın connect() ve send_file() metotları bloklar. Ana thread'de çağrılsalar
   pencere donar; bu yüzden arka planda çalıştırılırlar.
2. ChatClient olayları (gelen mesaj, ACK...) alma thread'inden bildirir. Qt'de pencere
   yalnızca ana thread'den güncellenebilir. Sinyaller bu sorunu çözer: başka thread'den
   gönderilen (emit) sinyal kuyruğa girer ve bağlı metot ana thread'de çalışır.
"""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

from PyQt6.QtCore import QObject, pyqtSignal

from client.network import ChatClient, ClientListener


class ClientSession(QObject, ClientListener):
    """Tek bir bağlantı. Her "Bağlan" işleminde yenisi oluşturulur."""

    connected = pyqtSignal()
    connect_failed = pyqtSignal(str)
    disconnected = pyqtSignal()
    info = pyqtSignal(str)
    error = pyqtSignal(str)

    text_received = pyqtSignal(str, str)            # gönderen, metin
    file_started = pyqtSignal(str, str, str, int)   # gönderen, aktarım no, dosya adı, boyut (byte)
    file_received = pyqtSignal(str, str, bool)      # aktarım no, kaydedilen yol, özet doğru mu
    file_aborted = pyqtSignal(str)                  # aktarım no; gönderen yarıda ayrıldı

    # Gönderilenler arayüzün verdiği anahtarla (key) izlenir; ağdaki kimlik (msg_id /
    # transfer_id) ancak gönderme bitince belli olur.
    sent = pyqtSignal(str, str)                     # key, ağdaki kimlik
    send_failed = pyqtSignal(str, str)              # key, neden
    progress = pyqtSignal(str, int, int)            # key veya aktarım no, biten parça, toplam parça
    acknowledged = pyqtSignal(str)                  # ağdaki kimlik

    def __init__(self, parent: QObject | None = None, **client_options):
        super().__init__(parent)
        self.client = ChatClient(listener=self, **client_options)
        # Tek işçili havuzlar gönderme sırasını korur. Metin ve dosya ayrı havuzdadır:
        # büyük bir PDF giderken yazılan mesaj beklemez.
        self._text_pool = ThreadPoolExecutor(max_workers=1)
        self._file_pool = ThreadPoolExecutor(max_workers=1)
        self._incoming: list[str] = []        # Gelen aktarımların numaraları
        self._uploading_key = ""              # O anda gönderilen dosyanın anahtarı

    # ------------------------------------------------------------------ arayüzün çağırdıkları

    def open(self) -> None:
        threading.Thread(target=self._connect, name="connect", daemon=True).start()

    def send_text(self, key: str, text: str) -> None:
        self._text_pool.submit(self._send, key, self.client.send_text, text)

    def send_file(self, key: str, path: str) -> None:
        self._file_pool.submit(self._upload, key, path)

    def close(self) -> threading.Thread:
        """Bağlantıyı arka planda kapatır; bitmesini beklemek isteyen dönen thread'e join() yapar."""
        self._text_pool.shutdown(wait=False, cancel_futures=True)
        self._file_pool.shutdown(wait=False, cancel_futures=True)
        thread = threading.Thread(target=self.client.close, name="close", daemon=True)
        thread.start()
        return thread

    # ------------------------------------------------------------------ arka planda çalışanlar

    def _connect(self) -> None:
        try:
            self.client.connect()
        except Exception as exc:  # Ağ, protokol veya anahtar hatası: hepsi kullanıcıya gösterilir
            self.connect_failed.emit(_describe(exc))
        else:
            self.connected.emit()

    def _send(self, key: str, func, argument: str) -> None:
        try:
            network_id = func(argument)
        except Exception as exc:
            self.send_failed.emit(key, _describe(exc))
        else:
            self.sent.emit(key, network_id)

    def _upload(self, key: str, path: str) -> None:
        self._uploading_key = key
        self._send(key, self.client.send_file, path)

    # ------------------------------------------------------------------ ClientListener olayları
    # Bu metotlar arka plan thread'lerinde çalışır: pencereye dokunmaz, yalnızca sinyal gönderir.

    def on_text(self, sender, text, msg_id):
        self.text_received.emit(sender, text)

    def on_file_started(self, sender, transfer_id, name, size):
        self._incoming.append(transfer_id)
        self.file_started.emit(sender, transfer_id, name, size)

    def on_file_progress(self, transfer_id, done, total):
        # ChatClient bu olayı hem gelen hem giden dosya için bildirir
        key = transfer_id if transfer_id in self._incoming else self._uploading_key
        self.progress.emit(key, done, total)

    def on_file_received(self, sender, path, ok):
        # Bir istemci dosyaları sırayla gönderir; biten aktarım en eski olandır
        self.file_received.emit(self._incoming.pop(0), path, ok)

    def on_ack(self, ref, sender):
        self.acknowledged.emit(ref)

    def on_info(self, message):
        if self.client.peer is None:  # Karşı istemci ayrıldı: yarım kalan dosyaları tamamlanmayacak
            for transfer_id in self._incoming:
                self.file_aborted.emit(transfer_id)
            self._incoming.clear()
        self.info.emit(message)

    def on_error(self, message):
        self.error.emit(message)

    def on_disconnected(self):
        self.disconnected.emit()


def _describe(exc: Exception) -> str:
    """Hatanın kullanıcıya gösterilecek metni (KeyError mesajını tırnak içine alır, onu düzeltir)."""
    if isinstance(exc, KeyError) and exc.args:
        return str(exc.args[0])
    if isinstance(exc, TimeoutError):
        return "Sunucu yanıt vermedi (zaman aşımı)"
    if isinstance(exc, ConnectionRefusedError):
        return "Bağlantı reddedildi; sunucu çalışıyor mu, IP ve port doğru mu?"
    return str(exc) or type(exc).__name__
