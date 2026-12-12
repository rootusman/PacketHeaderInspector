"""Packet Header Inspector - start here.

    python main.py                 open the app
    python main.py capture.pcap    open the app and load a file
"""
import sys

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from gui.theme import stylesheet
from gui.widgets import LogoMark
from gui.window import MainWindow


def main() -> int:
    app = QApplication(sys.argv)
    app.setStyle("Fusion")  # same look on Windows, macOS and Linux
    app.setApplicationName("Packet Header Inspector")
    app.setStyleSheet(stylesheet())
    app.setWindowIcon(QIcon(LogoMark(128).grab()))
    win = MainWindow()
    win.show()
    if len(sys.argv) > 1:
        win.open_path(sys.argv[1])
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
