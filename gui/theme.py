"""Black, orange and yellow theme for the PySide6 interface."""
from __future__ import annotations

import os
import tempfile

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPixmap, QPolygonF
from PySide6.QtCore import QPointF

C = dict(bg="#0A0A0A", side="#0F0F0F", panel="#141414", panel2="#1C1C1C", line="#2B2B2B",
         ink="#F5F1E8", muted="#A39B8B", orange="#FF7A00", yellow="#FFC400", ok="#7ED957")
SEV = {"critical": "#FF4D4F", "high": "#FF7A00", "medium": "#FFC400", "low": "#7DB7FF",
       "none": "#8C867A", "info": "#8C867A"}
SEV_ORDER = ["critical", "high", "medium", "low", "none"]
SEQ = ["#FF7A00", "#FFC400", "#FFE08A", "#C25E00", "#8C867A", "#5A5448"]
UI_FAMILIES = ["Segoe UI", "Inter", "Helvetica Neue", "Arial"]
MONO_FAMILIES = ["Cascadia Mono", "Consolas", "Menlo", "DejaVu Sans Mono", "Courier New"]


def qc(hex_color: str, alpha: float = 1.0) -> QColor:
    c = QColor(hex_color)
    c.setAlphaF(alpha)
    return c


def rgba(hex_color: str, alpha: float) -> str:
    c = QColor(hex_color)
    return f"rgba({c.red()},{c.green()},{c.blue()},{alpha})"


def ui_font(size: float = 10, bold: bool = False) -> QFont:
    f = QFont()
    f.setFamilies(UI_FAMILIES)
    f.setPointSizeF(size)
    f.setBold(bold)
    return f


def mono_font(size: float = 10, bold: bool = False) -> QFont:
    f = QFont()
    f.setFamilies(MONO_FAMILIES)
    f.setPointSizeF(size)
    f.setBold(bold)
    f.setStyleHint(QFont.StyleHint.Monospace)
    return f


def _arrow_png() -> str:
    path = os.path.join(tempfile.gettempdir(), "phi_arrow.png")
    pm = QPixmap(14, 14)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setBrush(QColor(C["yellow"]))
    p.setPen(Qt.PenStyle.NoPen)
    p.drawPolygon(QPolygonF([QPointF(2, 4), QPointF(12, 4), QPointF(7, 10)]))
    p.end()
    pm.save(path)
    return path.replace("\\", "/")


def stylesheet() -> str:
    arrow = _arrow_png()
    return f"""
* {{ font-family: "Segoe UI", "Inter", "Helvetica Neue", Arial; font-size: 13px; color: {C['ink']}; }}
QMainWindow, QDialog, QMessageBox {{ background: {C['bg']}; }}
QWidget#root {{ background: {C['bg']}; }}
QLabel {{ background: transparent; }}
QToolTip {{ background: {C['panel2']}; color: {C['ink']}; border: 1px solid {C['orange']}; padding: 6px 8px; }}

QFrame#sidebar {{ background: {C['side']}; border-right: 1px solid {C['line']}; }}
QFrame#card {{ background: {C['panel']}; border: 1px solid {C['line']}; border-radius: 16px; }}
QFrame#chip {{ background: {C['panel']}; border: 1px solid {C['line']}; border-radius: 15px; }}
QLabel[role="section"] {{ color: {C['muted']}; font-weight: 700; font-size: 12px; }}
QLabel[role="muted"] {{ color: {C['muted']}; }}
QLabel[role="title"] {{ font-size: 15px; font-weight: 700; }}

QPushButton {{ background: {C['panel2']}; border: 1px solid {C['line']}; border-radius: 10px; padding: 9px 16px; font-weight: 600; }}
QPushButton:hover {{ border-color: {C['orange']}; color: {C['yellow']}; }}
QPushButton:disabled {{ color: #5d584e; border-color: #222; }}
QPushButton#primary {{ border: none; color: #0A0A0A;
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {C['orange']}, stop:1 {C['yellow']}); }}
QPushButton#primary:hover {{ color: #0A0A0A;
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #FF8E26, stop:1 #FFD23D); }}
QPushButton#chipbtn {{ padding: 6px 12px; border-radius: 14px; font-weight: 500; color: {C['muted']}; }}
QPushButton#chipbtn:hover {{ color: {C['yellow']}; }}

QLineEdit, QSpinBox, QComboBox {{ background: {C['panel2']}; border: 1px solid {C['line']}; border-radius: 10px;
    padding: 8px 12px; selection-background-color: {C['orange']}; selection-color: #0A0A0A; }}
QLineEdit:focus, QSpinBox:focus, QComboBox:focus {{ border-color: {C['orange']}; }}
QComboBox::drop-down {{ border: none; width: 28px; }}
QComboBox::down-arrow {{ image: url({arrow}); width: 12px; height: 12px; }}
QComboBox QAbstractItemView {{ background: {C['panel2']}; border: 1px solid {C['line']}; outline: 0;
    selection-background-color: #2A1B08; selection-color: {C['yellow']}; }}
QSpinBox::up-button, QSpinBox::down-button {{ width: 0; border: none; }}

QTabWidget::pane {{ border: none; top: 6px; }}
QTabBar {{ background: transparent; }}
QTabBar::tab {{ background: transparent; color: {C['muted']}; padding: 10px 20px; margin-right: 6px; font-weight: 600;
    border-bottom: 2px solid transparent; }}
QTabBar::tab:hover {{ color: {C['ink']}; }}
QTabBar::tab:selected {{ color: {C['yellow']}; border-bottom: 2px solid {C['orange']}; }}

QTableView {{ background: {C['panel']}; alternate-background-color: #171717; border: 1px solid {C['line']}; border-radius: 12px;
    gridline-color: transparent; selection-background-color: #2A1B08; selection-color: {C['ink']}; outline: 0; }}
QTableView::item {{ padding: 0 10px; border: none; }}
QTableView::item:hover {{ background: #1F1710; }}
QHeaderView {{ background: {C['panel2']}; border: none; }}
QHeaderView::section {{ background: {C['panel2']}; color: {C['muted']}; border: none; border-bottom: 1px solid {C['line']};
    padding: 10px 12px; font-weight: 700; }}
QHeaderView::section:hover {{ color: {C['yellow']}; }}
QTableCornerButton::section {{ background: {C['panel2']}; border: none; }}

QScrollArea {{ border: none; background: transparent; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}
QScrollBar:vertical {{ background: transparent; width: 12px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: #3A3A3A; border-radius: 4px; min-height: 36px; }}
QScrollBar::handle:vertical:hover {{ background: {C['orange']}; }}
QScrollBar:horizontal {{ background: transparent; height: 12px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: #3A3A3A; border-radius: 4px; min-width: 36px; }}
QScrollBar::handle:horizontal:hover {{ background: {C['orange']}; }}
QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page {{ background: none; border: none; width: 0; height: 0; }}

QProgressBar {{ background: {C['panel2']}; border: none; border-radius: 2px; max-height: 4px; min-height: 4px; }}
QProgressBar::chunk {{ border-radius: 2px; background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {C['orange']}, stop:1 {C['yellow']}); }}
QTextBrowser {{ background: {C['panel']}; border: 1px solid {C['line']}; border-radius: 12px; padding: 12px; }}
"""
