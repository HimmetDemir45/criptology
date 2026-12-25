"""İstemci penceresi — Yunus Özkan.

Solda bağlantı formu, sağda mesajlar ve dosyalar bulunur. Pencere ağ işlemlerini
ClientSession üzerinden başlatır ve sonuçlarını onun sinyallerinden öğrenir.
"""

from __future__ import annotations

import os
from datetime import datetime

from PyQt6.QtCore import Qt, QUrl
from PyQt6.QtGui import QColor, QDesktopServices
from PyQt6.QtWidgets import (
    QAbstractItemView, QComboBox, QFileDialog, QFormLayout, QGroupBox, QHBoxLayout, QHeaderView,
    QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QPushButton, QSpinBox, QSplitter,
    QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from client.gui.session import ClientSession
from common import config
from common.protocol import Mode, new_id
from crypto import AES_IMPLEMENTATIONS
from crypto.key_exchange import available_methods, get_method, unavailable_methods

AES_LABELS = {"lib": "Kütüphaneli", "manual": "Kütüphanesiz (manuel)"}
FILE_COLUMNS = ("Yön", "Kişi", "Dosya", "Boyut", "Durum")
STATUS_COLUMN = FILE_COLUMNS.index("Durum")

SENT = "Gönderildi"          # Tamamı sunucuya gitti, karşı istemciden ACK bekleniyor
UNFINISHED = "Yarım kaldı"

GREEN, RED, GRAY = "#1b7f3b", "#b3261e", "#6b6b6b"


def format_size(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.1f} MB"


class ChatWindow(QMainWindow):
    def __init__(self, download_dir: str = config.CLIENT_DOWNLOAD_DIR):
        super().__init__()
        self.download_dir = download_dir
        self.session: ClientSession | None = None
        self._online = False
        self._message_items: dict[str, QListWidgetItem] = {}   # key -> gönderilen mesajın satırı
        self._file_items: dict[str, QTableWidgetItem] = {}     # key -> dosyanın "Durum" hücresi
        self._waiting_ack: dict[str, str] = {}                 # ağdaki kimlik -> key
        self._early_acks: set[str] = set()                     # "sent" sinyalinden önce gelen ACK'ler

        self.setWindowTitle("Güvenli Haberleşme - İstemci")
        self.resize(980, 640)
        splitter = QSplitter()
        splitter.addWidget(self._build_connection_panel())
        splitter.addWidget(self._build_chat_panel())
        splitter.setStretchFactor(1, 1)
        splitter.setChildrenCollapsible(False)
        self.setCentralWidget(splitter)

        self._update_mode_fields()
        self._set_state("Bağlı değil", GRAY)
        self._update_enabled()

    # ------------------------------------------------------------------ pencerenin kurulması

    def _build_connection_panel(self) -> QWidget:
        self.host_edit = QLineEdit("127.0.0.1")
        self.port_spin = QSpinBox()
        self.port_spin.setRange(1, 65535)
        self.port_spin.setValue(config.DEFAULT_PORT)
        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("Ör. Ali")
        self.name_edit.setMaxLength(32)

        self.mode_combo = QComboBox()
        self.mode_combo.addItem("Güvensiz (şifresiz)", Mode.INSECURE)
        self.mode_combo.addItem("Güvenli (AES-128)", Mode.SECURE)
        self.mode_combo.currentIndexChanged.connect(self._update_mode_fields)

        self.method_combo = QComboBox()
        for name in available_methods():
            self.method_combo.addItem(get_method(name).description or name, name)
        missing = "\n".join(f"{name}: {reason}" for name, reason in unavailable_methods().items())
        self.method_combo.setToolTip(missing)

        self.aes_combo = QComboBox()
        for name in AES_IMPLEMENTATIONS:
            self.aes_combo.addItem(AES_LABELS.get(name, name), name)

        self.form = QGroupBox("Bağlantı")
        layout = QFormLayout(self.form)
        layout.addRow("Sunucu IP", self.host_edit)
        layout.addRow("Port", self.port_spin)
        layout.addRow("Adınız", self.name_edit)
        layout.addRow("Mod", self.mode_combo)
        layout.addRow("Anahtar yöntemi", self.method_combo)
        layout.addRow("AES", self.aes_combo)

        self.connect_button = QPushButton("Bağlan")
        self.connect_button.clicked.connect(self._toggle_connection)
        self.name_edit.returnPressed.connect(self.connect_button.click)

        self.state_label = QLabel()
        self.state_label.setWordWrap(True)
        self.details_label = QLabel()
        self.details_label.setWordWrap(True)
        for label in (self.state_label, self.details_label):
            label.setTextFormat(Qt.TextFormat.PlainText)

        panel = QWidget()
        panel.setMinimumWidth(290)
        panel_layout = QVBoxLayout(panel)
        panel_layout.addWidget(self.form)
        panel_layout.addWidget(self.connect_button)
        panel_layout.addWidget(self.state_label)
        panel_layout.addWidget(self.details_label)
        panel_layout.addStretch()
        return panel

    def _build_chat_panel(self) -> QWidget:
        self.messages = QListWidget()
        self.messages.setWordWrap(True)
        self.messages.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)

        self.text_edit = QLineEdit()
        self.text_edit.setPlaceholderText("Mesaj yazın")
        self.text_edit.returnPressed.connect(self._send_text)
        self.send_button = QPushButton("Gönder")
        self.send_button.clicked.connect(self._send_text)
        self.file_button = QPushButton("PDF gönder...")
        self.file_button.clicked.connect(self._choose_file)

        self.files = QTableWidget(0, len(FILE_COLUMNS))
        self.files.setHorizontalHeaderLabels(FILE_COLUMNS)
        self.files.verticalHeader().hide()
        self.files.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.files.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        header = self.files.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(FILE_COLUMNS.index("Dosya"), QHeaderView.ResizeMode.Stretch)
        self.folder_button = QPushButton("Gelen dosyalar klasörünü aç")
        self.folder_button.clicked.connect(self._open_folder)

        write_row = QHBoxLayout()
        write_row.addWidget(self.text_edit, 1)
        write_row.addWidget(self.send_button)
        write_row.addWidget(self.file_button)

        messages_box = QGroupBox("Mesajlar")
        messages_layout = QVBoxLayout(messages_box)
        messages_layout.addWidget(self.messages)
        messages_layout.addLayout(write_row)
        files_box = QGroupBox("Dosyalar")
        files_layout = QVBoxLayout(files_box)
        files_layout.addWidget(self.files)
        files_layout.addWidget(self.folder_button, alignment=Qt.AlignmentFlag.AlignRight)

        panel = QSplitter(Qt.Orientation.Vertical)
        panel.addWidget(messages_box)
        panel.addWidget(files_box)
        panel.setStretchFactor(0, 3)
        panel.setStretchFactor(1, 2)
        panel.setChildrenCollapsible(False)
        return panel

    # ------------------------------------------------------------------ bağlantı

    def _toggle_connection(self) -> None:
        if self._online:
            self.session.close()  # Sonuç "disconnected" sinyaliyle gelir
            return
        host, name = self.host_edit.text().strip(), self.name_edit.text().strip()
        if not host or not name:
            self._set_state("Sunucu IP ve ad boş bırakılamaz", RED)
            return
        secure = self.mode_combo.currentData() == Mode.SECURE
        try:
            session = ClientSession(
                self, host=host, port=self.port_spin.value(), name=name,
                mode=self.mode_combo.currentData(),
                method=self.method_combo.currentData() if secure else None,
                download_dir=self.download_dir, aes_impl=self.aes_combo.currentData(),
            )
        except ValueError as exc:  # Güvenli mod seçili ama kullanılabilir yöntem yok
            self._set_state(str(exc), RED)
            return
        session.connected.connect(self._on_connected)
        session.connect_failed.connect(self._on_connect_failed)
        session.disconnected.connect(self._on_disconnected)
        session.info.connect(self._on_info)
        session.error.connect(lambda message: self._add_note(f"Hata: {message}", RED))
        session.text_received.connect(self._on_text)
        session.file_started.connect(self._on_file_started)
        session.file_received.connect(self._on_file_received)
        session.file_aborted.connect(lambda key: self._finish_file(key, UNFINISHED, RED))
        session.sent.connect(self._on_sent)
        session.send_failed.connect(self._on_send_failed)
        session.progress.connect(self._on_progress)
        session.acknowledged.connect(self._on_acknowledged)
        self.session = session
        self._set_state("Bağlanıyor...", GRAY)
        self.details_label.clear()
        self._update_enabled()
        session.open()

    def _on_connected(self) -> None:
        if self.session is None:
            return  # Bağlantı kurulur kurulmaz koptu, "disconnected" önce işlendi
        self._online = True
        client = self.session.client
        if client.mode == Mode.SECURE:
            self._set_state(f"Bağlı - güvenli mod ({self.method_combo.currentText()})", GREEN)
        else:
            self._set_state("Bağlı - güvensiz mod: veriler ağda açık gider", RED)
        self._update_details()
        self._update_enabled()
        self.text_edit.setFocus()
        self._add_note("Sunucuya bağlanıldı")

    def _on_connect_failed(self, reason: str) -> None:
        self._end_session()
        self._set_state(f"Bağlanılamadı: {reason}", RED)

    def _on_disconnected(self) -> None:
        self._end_session()
        self._set_state("Bağlantı kapandı", GRAY)
        self._add_note("Sunucu bağlantısı kapandı")
        for key, item in list(self._file_items.items()):  # Biten aktarımlar bu sözlükten çıkarılmıştır
            if item.text() != SENT:
                self._finish_file(key, UNFINISHED, RED)
        self._file_items.clear()
        self._message_items.clear()
        self._waiting_ack.clear()
        self._early_acks.clear()

    def _end_session(self) -> None:
        self.session.close()
        self.session = None
        self._online = False
        self.details_label.clear()
        self._update_enabled()

    def _on_info(self, message: str) -> None:
        self._add_note(message)
        self._update_details()

    def _update_details(self) -> None:
        if self.session is None:
            return
        client = self.session.client
        lines = [f"Karşı istemci: {client.peer or 'henüz yok'}"]
        if client.kx_stats:
            stats = client.kx_stats
            lines += [
                f"Anahtar üretme: {stats['keygen_ms']:.2f} ms",
                f"Anahtar değişimi: {stats['exchange_ms']:.2f} ms",
                f"Anahtar değişimi boyutu: {stats['bytes_total']} byte",
            ]
        self.details_label.setText("\n".join(lines))

    def _update_mode_fields(self) -> None:
        secure = self.mode_combo.currentData() == Mode.SECURE
        self.method_combo.setEnabled(secure)
        self.aes_combo.setEnabled(secure)

    def _update_enabled(self) -> None:
        connecting = self.session is not None and not self._online
        self.form.setEnabled(self.session is None)
        self.connect_button.setEnabled(not connecting)
        self.connect_button.setText("Bağlantıyı kes" if self._online else "Bağlan")
        for widget in (self.text_edit, self.send_button, self.file_button):
            widget.setEnabled(self._online)

    def _set_state(self, text: str, color: str) -> None:
        self.state_label.setText(text)
        self.state_label.setStyleSheet(f"color: {color}; font-weight: bold;")

    # ------------------------------------------------------------------ gönderme

    def _send_text(self) -> None:
        text = self.text_edit.text().strip()
        if not text or not self._online:
            return
        key = new_id()
        self._message_items[key] = self._add_message("Ben", text)
        self.text_edit.clear()
        self.session.send_text(key, text)

    def _choose_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Gönderilecek PDF'i seçin", "", "PDF dosyaları (*.pdf)")
        if path:
            self.send_file(path)

    def send_file(self, path: str) -> None:
        if not self._online:
            return
        try:
            size = os.path.getsize(path)
        except OSError as exc:
            self._add_note(f"Dosya okunamadı: {exc}", RED)
            return
        if size == 0:
            self._add_note(f"Boş dosya gönderilemez: {os.path.basename(path)}", RED)
            return
        key = new_id()
        self._add_file(key, "Giden", self.session.client.peer or "-", os.path.basename(path), size)
        self.session.send_file(key, path)

    def _on_sent(self, key: str, network_id: str) -> None:
        if key in self._file_items:
            self._file_items[key].setText(SENT)
        self._waiting_ack[network_id] = key
        if network_id in self._early_acks:
            self._early_acks.discard(network_id)
            self._on_acknowledged(network_id)

    def _on_acknowledged(self, network_id: str) -> None:
        """Karşı istemci mesajı veya dosyanın tamamını aldı."""
        key = self._waiting_ack.pop(network_id, None)
        if key is None:
            self._early_acks.add(network_id)
        elif key in self._message_items:
            item = self._message_items.pop(key)
            item.setText(f"{item.text()}  ✓")
        elif key in self._file_items:
            self._finish_file(key, "Teslim edildi ✓", GREEN)

    def _on_send_failed(self, key: str, reason: str) -> None:
        if key in self._file_items:
            self._finish_file(key, "Gönderilemedi", RED)
        self._message_items.pop(key, None)
        self._add_note(f"Gönderilemedi: {reason}", RED)

    # ------------------------------------------------------------------ alma

    def _on_text(self, sender: str, text: str) -> None:
        self._add_message(sender, text)

    def _on_file_started(self, sender: str, transfer_id: str, name: str, size: int) -> None:
        self._add_file(transfer_id, "Gelen", sender, name, size)

    def _on_progress(self, key: str, done: int, total: int) -> None:
        if key in self._file_items:
            self._file_items[key].setText(f"%{100 * done // total}")

    def _on_file_received(self, transfer_id: str, path: str, ok: bool) -> None:
        if transfer_id not in self._file_items:
            return
        self._file_items[transfer_id].setToolTip(os.path.abspath(path))
        if ok:
            self._finish_file(transfer_id, "Kaydedildi ✓", GREEN)
        else:
            self._finish_file(transfer_id, "BOZUK (özet eşleşmedi)", RED)

    # ------------------------------------------------------------------ listeler

    def _add_message(self, sender: str, text: str) -> QListWidgetItem:
        item = QListWidgetItem(f"{datetime.now():%H:%M}  {sender}: {text}")
        self.messages.addItem(item)
        self.messages.scrollToBottom()
        return item

    def _add_note(self, text: str, color: str = GRAY) -> None:
        item = QListWidgetItem(f"{datetime.now():%H:%M}  {text}")
        item.setForeground(QColor(color))
        self.messages.addItem(item)
        self.messages.scrollToBottom()

    def _add_file(self, key: str, direction: str, person: str, name: str, size: int) -> None:
        row = self.files.rowCount()
        self.files.insertRow(row)
        for column, value in enumerate((direction, person, name, format_size(size), "Bekliyor")):
            self.files.setItem(row, column, QTableWidgetItem(value))
        self._file_items[key] = self.files.item(row, STATUS_COLUMN)
        self.files.scrollToBottom()

    def _finish_file(self, key: str, status: str, color: str) -> None:
        item = self._file_items.pop(key, None)
        if item is None:
            return
        item.setText(status)
        item.setForeground(QColor(color))

    def _open_folder(self) -> None:
        os.makedirs(self.download_dir, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(os.path.abspath(self.download_dir)))

    def closeEvent(self, event) -> None:
        if self._online:
            self.session.close().join(timeout=2)  # Sunucuya BYE gitsin
        super().closeEvent(event)
