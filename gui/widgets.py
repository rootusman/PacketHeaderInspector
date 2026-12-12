"""Custom widgets: charts, header diagram, tables and cards (all painted with QPainter)."""
from __future__ import annotations

import html
import math

from PySide6.QtCore import QAbstractTableModel, QEvent, QModelIndex, QRectF, QSortFilterProxyModel, Qt
from PySide6.QtGui import (QBrush, QConicalGradient, QFontMetrics, QLinearGradient, QPainter, QPainterPath, QPen)
from PySide6.QtWidgets import (QAbstractItemView, QFrame, QHBoxLayout, QLabel, QSizePolicy, QStyle,
                               QStyledItemDelegate, QStyleOptionViewItem, QTableView, QToolTip, QVBoxLayout, QWidget)

from src.analyze import RANK
from src.knowledge import RULES

from .theme import C, SEQ, SEV, mono_font, qc, rgba, ui_font

AL = Qt.AlignmentFlag


def nice_step(x: float) -> float:
    if x <= 0:
        return 1.0
    mag = 10 ** math.floor(math.log10(x))
    for m in (1, 2, 2.5, 5, 10):
        if x <= m * mag:
            return m * mag
    return 10 * mag


def pill_label(sev: str, text: str | None = None) -> QLabel:
    col = SEV.get(sev, SEV["none"])
    lab = QLabel(text or sev.capitalize())
    lab.setStyleSheet(f"color:{col}; background:{rgba(col, .16)}; border:1px solid {rgba(col, .4)};"
                      "border-radius:10px; padding:2px 10px; font-weight:700; font-size:11px;")
    lab.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
    return lab


def make_card(title: str | None = None, margins=(20, 16, 20, 18)):
    card = QFrame()
    card.setObjectName("card")
    lay = QVBoxLayout(card)
    lay.setContentsMargins(*margins)
    lay.setSpacing(10)
    if title:
        t = QLabel(title)
        t.setProperty("role", "title")
        lay.addWidget(t)
    return card, lay


def clear_layout(layout) -> None:
    while layout.count():
        item = layout.takeAt(0)
        w = item.widget()
        if w is not None:
            w.setParent(None)
            w.deleteLater()
        elif item.layout():
            clear_layout(item.layout())


# ---------------------------------------------------------------- stat card
class StatCard(QFrame):
    def __init__(self, caption: str):
        super().__init__()
        self.setObjectName("card")
        self.accent = C["orange"]
        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 14, 18, 14)
        lay.setSpacing(2)
        self.value = QLabel("0")
        self.caption = QLabel(caption)
        self.caption.setProperty("role", "muted")
        lay.addWidget(self.value)
        lay.addWidget(self.caption)

    def set(self, value: str, caption: str | None = None, color: str | None = None) -> None:
        self.accent = color or C["orange"]
        self.value.setText(value)
        self.value.setStyleSheet(f"font-size:30px; font-weight:800; color:{color or C['ink']};")
        if caption:
            self.caption.setText(caption)
        self.update()

    def paintEvent(self, e):
        super().paintEvent(e)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(qc(self.accent))
        p.drawRoundedRect(QRectF(0, 16, 5, self.height() - 32), 2.5, 2.5)


class LogoMark(QWidget):
    def __init__(self, size: int = 42):
        super().__init__()
        self.setFixedSize(size, size)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        s = self.width()
        p.setPen(QPen(qc(C["line"]), 1))
        p.setBrush(qc(C["panel2"]))
        p.drawRoundedRect(QRectF(.5, .5, s - 1, s - 1), s * .28, s * .28)
        u = s / 44
        p.setPen(Qt.PenStyle.NoPen)
        rows = [(9, 11, 6, C["orange"], 1), (17, 11, 6, C["orange"], .6), (25, 11, 10, C["orange"], .35),
                (9, 19, 12, C["orange"], .35), (23, 19, 12, C["yellow"], 1), (9, 27, 26, C["orange"], .2)]
        for x, y, w, col, a in rows:
            p.setBrush(qc(col, a))
            p.drawRoundedRect(QRectF(x * u, y * u, w * u, 6 * u), 1.5 * u, 1.5 * u)


# ---------------------------------------------------------------- charts
class Ring(QWidget):
    """A ring that shows the share of clean packets."""

    def __init__(self):
        super().__init__()
        self.pct, self.color = 100.0, C["ok"]
        self.setFixedSize(120, 120)

    def set(self, pct: float, color: str) -> None:
        self.pct, self.color = pct, color
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = QRectF(10, 10, self.width() - 20, self.height() - 20)
        p.setPen(QPen(qc(C["line"]), 10))
        p.drawArc(rect, 0, 360 * 16)
        grad = QConicalGradient(rect.center(), 90)
        grad.setColorAt(0, qc(self.color))
        grad.setColorAt(1, qc(C["yellow"] if self.color != C["ok"] else C["ok"]))
        p.setPen(QPen(QBrush(grad), 10, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawArc(rect, 90 * 16, int(-self.pct * 3.6 * 16))
        p.setPen(qc(C["ink"]))
        p.setFont(ui_font(17, True))
        p.drawText(QRectF(0, 34, self.width(), 30), AL.AlignCenter, f"{self.pct:.0f}%")
        p.setPen(qc(C["muted"]))
        p.setFont(ui_font(8.5))
        p.drawText(QRectF(0, 62, self.width(), 18), AL.AlignCenter, "clean")


class Donut(QWidget):
    def __init__(self):
        super().__init__()
        self.items, self.total_text = [], ""
        self.setMinimumHeight(230)

    def set_data(self, items, total_text: str) -> None:
        self.items, self.total_text = items, total_text
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        if not self.items:
            return
        size = min(self.height() - 16, self.width() * 0.52, 200)
        thick = size * 0.15
        rect = QRectF(8 + thick / 2, 8 + thick / 2, size - thick, size - thick)
        total = sum(v for _, v, _ in self.items) or 1
        start = 90.0
        for _, v, col in self.items:
            span = 360.0 * v / total
            p.setPen(QPen(qc(col), thick, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap))
            p.drawArc(rect, int(start * 16), int(-max(span - 1.6, 0.4) * 16))
            start -= span
        p.setPen(qc(C["ink"]))
        p.setFont(ui_font(16, True))
        p.drawText(QRectF(8, 8 + size / 2 - 24, size, 28), AL.AlignCenter, self.total_text)
        p.setPen(qc(C["muted"]))
        p.setFont(ui_font(9))
        p.drawText(QRectF(8, 8 + size / 2 + 2, size, 18), AL.AlignCenter, "packets")
        x, y = size + 34, max(10, (self.height() - 26 * min(len(self.items), 7)) / 2)
        for label, v, col in self.items[:7]:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(qc(col))
            p.drawRoundedRect(QRectF(x, y + 5, 10, 10), 3, 3)
            p.setPen(qc(C["ink"]))
            p.setFont(ui_font(10))
            p.drawText(QRectF(x + 18, y, 120, 20), AL.AlignVCenter | AL.AlignLeft, label)
            p.setPen(qc(C["muted"]))
            p.drawText(QRectF(self.width() - 64, y, 56, 20), AL.AlignVCenter | AL.AlignRight, f"{100 * v / total:.0f}%")
            y += 26


class BarChart(QWidget):
    """Vertical, stacked or horizontal bars drawn with QPainter."""

    def __init__(self, horizontal: bool = False, stacked: bool = False, height: int = 230):
        super().__init__()
        self.horizontal, self.stacked = horizontal, stacked
        self.cats, self.series, self.bar_colors, self.label_every = [], [], None, 1
        self.setMinimumHeight(height)

    def set_data(self, cats, series, bar_colors=None, label_every: int = 1) -> None:
        self.cats, self.series, self.bar_colors, self.label_every = list(cats), series, bar_colors, label_every
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        if not self.cats or not self.series or not any(sum(s[1]) for s in self.series):
            p.setPen(qc(C["muted"]))
            p.setFont(ui_font(10))
            p.drawText(QRectF(0, 0, w, h), AL.AlignCenter, "No data")
            return
        (self._paint_h if self.horizontal else self._paint_v)(p, w, h)

    def _paint_v(self, p, w, h):
        n, multi = len(self.cats), len(self.series) > 1
        top, left, right, bottom = (30 if multi else 10), 44, 8, 28
        pw, ph = w - left - right, h - top - bottom
        if self.stacked:
            maxv = max(sum(s[1][i] for s in self.series) for i in range(n))
        else:
            maxv = max(max(s[1]) for s in self.series)
        step = nice_step(maxv / 4)
        ymax = step * math.ceil(maxv / step) or step
        p.setFont(ui_font(8.5))
        for k in range(int(round(ymax / step)) + 1):
            v = k * step
            y = top + ph - ph * v / ymax
            p.setPen(QPen(qc(C["line"], .9), 1))
            p.drawLine(int(left), int(y), int(w - right), int(y))
            p.setPen(qc(C["muted"]))
            p.drawText(QRectF(0, y - 9, left - 8, 18), AL.AlignVCenter | AL.AlignRight, f"{v:g}")
        slot = pw / n
        bw = slot * (0.78 if n <= 24 else 0.9)
        p.setPen(Qt.PenStyle.NoPen)
        for i in range(n):
            x0 = left + i * slot + (slot - bw) / 2
            base = 0.0
            for si, (_, vals, col) in enumerate(self.series):
                v = vals[i]
                if v <= 0:
                    continue
                color = self.bar_colors[i] if (self.bar_colors and not multi) else col
                if self.stacked:
                    rect = QRectF(x0, top + ph - ph * (base + v) / ymax, bw, ph * v / ymax)
                    base += v
                else:
                    sub = bw / len(self.series)
                    rect = QRectF(x0 + si * sub, top + ph - ph * v / ymax, max(sub - (2 if multi else 0), 1), ph * v / ymax)
                path = QPainterPath()
                r = min(4.0, rect.width() / 2, rect.height() / 2)
                path.addRoundedRect(rect, r, r)
                p.fillPath(path, qc(color))
        p.setPen(qc(C["muted"]))
        p.setFont(ui_font(8.5))
        fm = QFontMetrics(p.font())
        for i, c in enumerate(self.cats):
            if i % self.label_every == 0:
                box = QRectF(left + i * slot - slot * (self.label_every - 1) / 2, h - bottom + 6, slot * self.label_every, 18)
                p.drawText(box, AL.AlignCenter, fm.elidedText(str(c), Qt.TextElideMode.ElideRight, int(box.width())))
        if multi:
            x = left
            for name, _, col in self.series:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(qc(col))
                p.drawRoundedRect(QRectF(x, 8, 10, 10), 3, 3)
                p.setPen(qc(C["muted"]))
                p.setFont(ui_font(9))
                p.drawText(QRectF(x + 16, 3, 90, 20), AL.AlignVCenter | AL.AlignLeft, name)
                x += 100

    def _paint_h(self, p, w, h):
        n = len(self.cats)
        vals = self.series[0][1]
        maxv = max(vals) or 1
        label_w = min(210, int(w * 0.42))
        left, right = label_w + 12, 46
        row_h = (h - 12) / n
        bar_h = min(18.0, row_h * 0.62)
        fm = QFontMetrics(ui_font(9.5))
        for i, (c, v) in enumerate(zip(self.cats, vals)):
            y = 6 + i * row_h + (row_h - bar_h) / 2
            p.setPen(qc(C["ink"]))
            p.setFont(ui_font(9.5))
            p.drawText(QRectF(0, y - 4, label_w, bar_h + 8), AL.AlignVCenter | AL.AlignRight,
                       fm.elidedText(str(c), Qt.TextElideMode.ElideRight, label_w))
            bw = max((w - left - right) * v / maxv, 3)
            g = QLinearGradient(left, 0, left + bw, 0)
            g.setColorAt(0, qc(C["orange"]))
            g.setColorAt(1, qc(C["yellow"]))
            path = QPainterPath()
            path.addRoundedRect(QRectF(left, y, bw, bar_h), 5, 5)
            p.fillPath(path, QBrush(g))
            p.setPen(qc(C["muted"]))
            p.drawText(QRectF(left + bw + 8, y - 4, 60, bar_h + 8), AL.AlignVCenter | AL.AlignLeft, f"{v:,}")


# ---------------------------------------------------------------- IPv4 header diagram
LAYOUT = [
    [("version", "Version", 4, "IP version"), ("ihl", "Header length", 4, "4-byte words"),
     ("tos", "Type of service", 8, "priority"), ("total_len", "Total length", 16, "header + data")],
    [("id", "Identification", 16, "groups fragments"), ("flags", "Flags", 3, "DF, MF"),
     ("frag_offset", "Fragment offset", 13, "piece position")],
    [("ttl", "Time to live", 8, "hops left"), ("protocol", "Protocol", 8, "what is inside"),
     ("checksum", "Header checksum", 16, "check value")],
    [("src", "Source address", 32, "who sent it")],
    [("dst", "Destination address", 32, "who gets it")],
]
ROW_H, GAP, PAD, RULER_H = 72, 6, 14, 24
SHORT = {"Version": "Ver", "Header length": "IHL", "Flags": "Flg"}


class HeaderDiagram(QWidget):
    """The IPv4 header drawn as 32-bit rows. Fields with findings glow."""

    def __init__(self):
        super().__init__()
        self.row = None
        self.rows = [list(r) for r in LAYOUT]
        self.fields: list[dict] = []
        self.setMouseTracking(True)
        self._resize()

    def set_packet(self, row) -> None:
        self.row = row
        self.rows = [list(r) for r in LAYOUT]
        if row is not None and row["options_len"] > 0:
            self.rows.append([("options", "Options", 32, "extra header bytes")])
        self._resize()
        self.update()

    def _resize(self) -> None:
        self.setFixedHeight(PAD * 2 + RULER_H + len(self.rows) * (ROW_H + GAP))
        self.setMinimumWidth(480)

    def _values(self) -> dict:
        r = self.row
        return {"version": str(r["version"]), "ihl": f"{r['header_len'] // 4} ({r['header_len']} B)",
                "tos": f"0x{r['tos']:02x}", "total_len": f"{r['total_len']} B", "id": f"0x{r['ip_id']:04x}",
                "flags": r["flags"], "frag_offset": str(r["frag_offset"]), "ttl": str(r["ttl"]),
                "protocol": f"{r['protocol']} ({r['protocol_num']})",
                "checksum": f"0x{r['checksum']:04x} " + ("ok" if r["checksum_ok"] else "wrong"),
                "src": r["src_ip"], "dst": r["dst_ip"], "options": r["option_names"] or "none"}

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        W = self.width()
        bg = QPainterPath()
        bg.addRoundedRect(QRectF(.5, .5, W - 1, self.height() - 1), 18, 18)
        p.fillPath(bg, qc("#0F0F0F"))
        p.setClipPath(bg)
        p.setPen(QPen(qc(C["orange"], .06), 1))
        for gx in range(0, W, 24):
            p.drawLine(gx, 0, gx, self.height())
        for gy in range(0, self.height(), 24):
            p.drawLine(0, gy, W, gy)
        p.setClipping(False)
        p.setPen(QPen(qc(C["line"]), 1))
        p.drawPath(bg)

        values = self._values() if self.row is not None else {}
        marks: dict[str, list] = {}
        if self.row is not None:
            for f in self.row["findings"]:
                for key in f.field.split(","):
                    if key:
                        marks.setdefault(key, []).append(f)

        unit = (W - 2 * PAD - 31 * GAP) / 32
        # ruler
        p.setFont(mono_font(8))
        for bit in (0, 8, 16, 24):
            x = PAD + bit * (unit + GAP)
            p.setPen(QPen(qc(C["orange"], .7), 1))
            p.drawLine(int(x), PAD, int(x), PAD + 12)
            p.setPen(qc(C["muted"]))
            p.drawText(QRectF(x + 5, PAD - 3, 40, 16), AL.AlignVCenter | AL.AlignLeft, str(bit))

        self.fields = []
        y = PAD + RULER_H
        for row in self.rows:
            bit = 0
            for key, label, bits, desc in row:
                x = PAD + bit * (unit + GAP)
                width = bits * unit + (bits - 1) * GAP
                rect = QRectF(x, y, width, ROW_H)
                found = marks.get(key, [])
                col = None
                if found:
                    col = SEV[max((f.severity for f in found), key=RANK.get)]
                    for i, a in enumerate((.08, .14, .22)):  # soft glow
                        p.setPen(QPen(qc(col, a), 2))
                        p.setBrush(Qt.BrushStyle.NoBrush)
                        grow = 6 - i * 2
                        p.drawRoundedRect(rect.adjusted(-grow / 2, -grow / 2, grow / 2, grow / 2), 12, 12)
                p.setPen(QPen(qc(col or C["line"]), 1.6 if col else 1.2))
                p.setBrush(qc(col, .16) if col else qc(C["panel2"]))
                p.drawRoundedRect(rect, 11, 11)
                narrow = width < 90
                inner = rect.adjusted(6 if narrow else 10, 8, -4 if narrow else -8, -6)
                shown = SHORT.get(label, label) if narrow else label
                p.setPen(qc(col or C["muted"]))
                p.setFont(ui_font(8 if narrow else 8.5, True))
                fm = QFontMetrics(p.font())
                p.drawText(QRectF(inner.left(), inner.top(), inner.width(), 16), AL.AlignLeft | AL.AlignVCenter,
                           fm.elidedText(shown, Qt.TextElideMode.ElideRight, int(inner.width())))
                if self.row is not None:
                    p.setPen(qc(C["ink"]))
                    p.setFont(mono_font(9 if narrow else 10.5, True))
                    fm = QFontMetrics(p.font())
                    shown_v = values[key].split(" ")[0] if (narrow and key == "ihl") else values[key]
                    p.drawText(QRectF(inner.left(), inner.top() + 18, inner.width(), 20), AL.AlignLeft | AL.AlignVCenter,
                               fm.elidedText(shown_v, Qt.TextElideMode.ElideRight, int(inner.width())))
                    if found:
                        p.setPen(qc(col))
                        p.setFont(ui_font(8, True))
                        fm = QFontMetrics(p.font())
                        p.drawText(QRectF(inner.left(), inner.top() + 40, inner.width(), 16), AL.AlignLeft | AL.AlignVCenter,
                                   fm.elidedText(RULES[found[0].rule]["title"], Qt.TextElideMode.ElideRight, int(inner.width())))
                else:
                    p.setPen(qc(C["muted"], .8))
                    p.setFont(ui_font(8.5))
                    if not narrow:
                        p.drawText(QRectF(inner.left(), inner.top() + 20, inner.width(), 18), AL.AlignLeft | AL.AlignVCenter, desc)
                tip = f"{label}: {values[key]}" if self.row is not None else f"{label}: {desc}"
                if found:
                    tip += "\n" + " ".join(f.detail for f in found)
                self.fields.append(dict(rect=rect, tip=tip))
                bit += bits
            y += ROW_H + GAP

    def event(self, e):
        if e.type() == QEvent.Type.ToolTip:
            pos = e.pos()
            tip = next((f["tip"] for f in self.fields if f["rect"].contains(pos) and f["tip"]), "")
            if tip:
                QToolTip.showText(e.globalPos(), tip, self)
            else:
                QToolTip.hideText()
            return True
        return super().event(e)


# ---------------------------------------------------------------- cards
def finding_card(e: dict) -> QFrame:
    col = SEV.get(e["severity"], SEV["none"])
    card = QFrame()
    card.setObjectName("fcard")
    card.setStyleSheet(f"QFrame#fcard {{ background:{C['panel2']}; border:1px solid {C['line']};"
                       f"border-left:4px solid {col}; border-radius:12px; }}")
    lay = QVBoxLayout(card)
    lay.setContentsMargins(16, 12, 16, 12)
    lay.setSpacing(5)
    head = QHBoxLayout()
    head.setSpacing(10)
    head.addWidget(pill_label(e["severity"]))
    title = QLabel(e["title"])
    title.setStyleSheet("font-weight:700; font-size:14px;")
    head.addWidget(title)
    head.addStretch()
    lay.addLayout(head)
    for text in (html.escape(e["detail"]),
                 f"<b>Why it matters.</b> {html.escape(e['why'])}",
                 f"<b>What to do.</b> {html.escape(e['action'])}"):
        lab = QLabel(text)
        lab.setWordWrap(True)
        lab.setTextFormat(Qt.TextFormat.RichText)
        lab.setStyleSheet(f"color:{C['ink']}; line-height:140%;")
        lay.addWidget(lab)
    ref = QLabel(e["ref"])
    ref.setProperty("role", "muted")
    ref.setStyleSheet(f"color:{C['muted']}; font-size:11px;")
    lay.addWidget(ref)
    return card


def knowledge_card(a: dict) -> QFrame:
    col = SEV.get(a.get("level", "none"), C["orange"]) if a["kind"] == "rule" else C["orange"]
    return finding_card(dict(severity="info", title=a["title"], detail=a["summary"], why=a.get("why", ""),
                             action=a.get("action", ""), ref=a["ref"])) if False else _knowledge(a, col)


def _knowledge(a: dict, col: str) -> QFrame:
    card = QFrame()
    card.setObjectName("fcard")
    card.setStyleSheet(f"QFrame#fcard {{ background:{C['panel2']}; border:1px solid {C['line']};"
                       f"border-left:4px solid {col}; border-radius:12px; }}")
    lay = QVBoxLayout(card)
    lay.setContentsMargins(16, 12, 16, 12)
    lay.setSpacing(5)
    title = QLabel(a["title"])
    title.setStyleSheet("font-weight:700; font-size:14px;")
    lay.addWidget(title)
    parts = [html.escape(a["summary"])]
    if a.get("why"):
        parts += [f"<b>Why it matters.</b> {html.escape(a['why'])}", f"<b>What to do.</b> {html.escape(a['action'])}"]
    for text in parts:
        lab = QLabel(text)
        lab.setWordWrap(True)
        lab.setTextFormat(Qt.TextFormat.RichText)
        lay.addWidget(lab)
    ref = QLabel(a["ref"])
    ref.setStyleSheet(f"color:{C['muted']}; font-size:11px;")
    lay.addWidget(ref)
    return card


# ---------------------------------------------------------------- packet table
class PacketModel(QAbstractTableModel):
    def __init__(self, cols):
        super().__init__()
        self.cols, self.rows = cols, []

    def set_frame(self, frame) -> None:
        self.beginResetModel()
        self.rows = frame[[k for k, _, _ in self.cols]].astype(object).to_numpy().tolist()
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.cols)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.cols[section][1]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        v = self.rows[index.row()][index.column()]
        kind = self.cols[index.column()][2]
        if role == Qt.ItemDataRole.DisplayRole:
            return str(int(v)) if kind == "risk" else str(v).capitalize() if kind == "sev" else str(v)
        if role == Qt.ItemDataRole.UserRole:
            return RANK.get(v, 0) if kind == "sev" else v
        if role == Qt.ItemDataRole.FontRole and kind == "mono":
            return mono_font(10)
        if role == Qt.ItemDataRole.TextAlignmentRole:
            return int(AL.AlignVCenter | AL.AlignLeft)
        return None


class SevDelegate(QStyledItemDelegate):
    def paint(self, painter, option, index):
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        text, opt.text = opt.text, ""
        opt.widget.style().drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)
        col = SEV.get(text.lower(), SEV["none"])
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setFont(ui_font(9, True))
        fm = QFontMetrics(painter.font())
        w = fm.horizontalAdvance(text) + 22
        rect = QRectF(option.rect.left() + 8, option.rect.center().y() - 11, w, 22)
        painter.setPen(QPen(qc(col, .45), 1))
        painter.setBrush(qc(col, .16))
        painter.drawRoundedRect(rect, 11, 11)
        painter.setPen(qc(col))
        painter.drawText(rect, AL.AlignCenter, text)
        painter.restore()


class RiskDelegate(QStyledItemDelegate):
    def paint(self, painter, option, index):
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        text, opt.text = opt.text, ""
        opt.widget.style().drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)
        v = float(text or 0)
        col = SEV["critical"] if v >= 70 else SEV["high"] if v >= 40 else SEV["medium"] if v >= 15 else SEV["low"] if v > 0 else SEV["none"]
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        x, cy = option.rect.left() + 10, option.rect.center().y()
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(qc(C["line"]))
        painter.drawRoundedRect(QRectF(x, cy - 3, 64, 6), 3, 3)
        painter.setBrush(qc(col))
        painter.drawRoundedRect(QRectF(x, cy - 3, max(64 * v / 100, 3), 6), 3, 3)
        painter.setPen(qc(C["muted"]))
        painter.setFont(mono_font(9, True))
        painter.drawText(QRectF(x + 72, option.rect.top(), 40, option.rect.height()), AL.AlignVCenter | AL.AlignLeft, text)
        painter.restore()


class PacketTable(QTableView):
    def __init__(self, cols, widths=None, sort_col: int | None = 2):
        super().__init__()
        self.cols, self.sort_col = cols, sort_col
        self.src = PacketModel(cols)
        self.proxy = QSortFilterProxyModel(self)
        self.proxy.setSourceModel(self.src)
        self.proxy.setSortRole(Qt.ItemDataRole.UserRole)
        self.setModel(self.proxy)
        self.setSortingEnabled(True)
        self.setAlternatingRowColors(True)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.verticalHeader().setVisible(False)
        self.verticalHeader().setDefaultSectionSize(40)
        self.horizontalHeader().setStretchLastSection(True)
        self.horizontalHeader().setHighlightSections(False)
        for i, (_, _, kind) in enumerate(cols):
            if kind == "sev":
                self.setItemDelegateForColumn(i, SevDelegate(self))
            elif kind == "risk":
                self.setItemDelegateForColumn(i, RiskDelegate(self))
        for i, wd in enumerate(widths or []):
            self.setColumnWidth(i, wd)

    def set_frame(self, frame) -> None:
        self.src.set_frame(frame)
        if self.sort_col is not None:
            self.sortByColumn(self.sort_col, Qt.SortOrder.DescendingOrder)

    def packet_at(self, proxy_index) -> int:
        return int(self.src.rows[self.proxy.mapToSource(proxy_index).row()][0])
