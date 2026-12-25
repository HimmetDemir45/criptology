"""Arayüzü başlatır: python -m client.gui"""

import argparse
import sys

from PyQt6.QtWidgets import QApplication

from client.gui.window import ChatWindow
from common import config


def main() -> None:
    parser = argparse.ArgumentParser(description="Güvenli Haberleşme Projesi - İstemci arayüzü")
    parser.add_argument("--download-dir", default=config.CLIENT_DOWNLOAD_DIR,
                        help="Gelen dosyaların kaydedileceği klasör")
    args = parser.parse_args()

    app = QApplication(sys.argv[:1])
    window = ChatWindow(args.download_dir)
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
