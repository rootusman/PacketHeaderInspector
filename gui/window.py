"""Main window of the Packet Header Inspector (PySide6)."""
from __future__ import annotations

import html
import json
from pathlib import Path

import numpy as np
import pandas as pd
from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtWidgets import (QComboBox, QDialog, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QLabel, QLineEdit,
                               QMainWindow, QMessageBox, QProgressBar, QPushButton, QScrollArea, QSpinBox,
                               QStackedWidget, QTabWidget, QTextBrowser, QVBoxLayout, QWidget)

from src import analyze, extract, nlp
from src.analyze import RANK
from src.knowledge import RULES

from .theme import C, SEQ, SEV, SEV_ORDER
from .widgets import (BarChart, Donut, HeaderDiagram, LogoMark, PacketTable, Ring, StatCard, _knowledge, clear_layout,
                      finding_card, make_card, pill_label)

PKT_COLS = [("packet_no", "No.", "mono"), ("severity", "Severity", "sev"), ("risk", "Risk", "risk"),
            ("src_ip", "Source", "mono"), ("dst_ip", "Destination", "mono"), ("protocol", "Protocol", "text"),
            ("ttl", "TTL", "mono"), ("total_len", "Size", "mono"), ("flags", "Flags", "text"),
            ("finding_summary", "Findings", "text")]
PKT_WIDTHS = [64, 104, 120, 130, 130, 80, 54, 60, 76, 300]
ASK_COLS = [PKT_COLS[i] for i in (0, 1, 2, 3, 4, 5, 6)]
ASK_WIDTHS = [56, 100, 118, 126, 126, 76, 50]
SENDER_COLS = [("src_ip", "Sender", "mono"), ("packets", "Packets", "mono"), ("flagged", "Flagged", "mono"),
               ("highest_risk", "Highest risk", "risk"), ("protocols", "Protocols", "text")]
EXAMPLES = ["suspicious packets", "fragmented packets", "ttl below 10", "bad checksum",
            "packets larger than 1400 bytes", "spoofed packets"]


class Worker(QThread):
    done = Signal(object, str)
    failed = Signal(str)

    def __init__(self, fn, source: str):
        super().__init__()
        self.fn, self.source = fn, source

    def run(self) -> None:
        try:
            self.done.emit(self.fn(), self.source)
        except Exception as exc:  # shown to the user in a message box
            self.failed.emit(str(exc))


class LiveDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Capture live traffic")
        self.setMinimumWidth(420)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 20)
        lay.setSpacing(10)
        note = QLabel("Live capture needs administrator (Windows) or root (Linux, macOS) rights. "
                      "On Windows, install Npcap first.")
        note.setWordWrap(True)
        note.setProperty("role", "muted")
        lay.addWidget(note)
        self.count = QSpinBox()
        self.count.setRange(10, 5000)
        self.count.setValue(100)
        self.seconds = QSpinBox()
        self.seconds.setRange(5, 300)
        self.seconds.setValue(30)
        self.iface = QLineEdit()
        self.iface.setPlaceholderText("Network interface (optional)")
        for label, w in (("Packets to capture", self.count), ("Time limit (seconds)", self.seconds), ("Interface", self.iface)):
            row = QLabel(label)
            row.setProperty("role", "muted")
            lay.addWidget(row)
            lay.addWidget(w)
        buttons = QHBoxLayout()
        cancel, start = QPushButton("Cancel"), QPushButton("Start capture")
        start.setObjectName("primary")
        cancel.clicked.connect(self.reject)
        start.clicked.connect(self.accept)
        buttons.addStretch()
        buttons.addWidget(cancel)
        buttons.addWidget(start)
        lay.addSpacing(6)
        lay.addLayout(buttons)


def scroll_wrap(inner: QWidget) -> QScrollArea:
    sc = QScrollArea()
    sc.setWidgetResizable(True)
    sc.setFrameShape(QFrame.Shape.NoFrame)
    sc.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    sc.setWidget(inner)
    return sc


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Packet Header Inspector")
        self.resize(1400, 900)
        self.setMinimumSize(1100, 720)
        self.setAcceptDrops(True)
        self.df: pd.DataFrame | None = None
        self.source = ""
        self.worker: Worker | None = None
        self.kb = nlp.KnowledgeBase()

        root = QWidget()
        root.setObjectName("root")
        lay = QHBoxLayout(root)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        lay.addWidget(self._build_sidebar())
        lay.addWidget(self._build_main(), 1)
        self.setCentralWidget(root)

    # ------------------------------------------------------------ sidebar
    def _build_sidebar(self) -> QFrame:
        sb = QFrame()
        sb.setObjectName("sidebar")
        sb.setFixedWidth(280)
        v = QVBoxLayout(sb)
        v.setContentsMargins(20, 24, 20, 20)
        v.setSpacing(12)
        brand = QHBoxLayout()
        brand.setSpacing(12)
        brand.addWidget(LogoMark(44))
        name = QLabel(f"<span style='font-size:16px;font-weight:800'>Packet Header</span><br>"
                      f"<span style='font-size:16px;font-weight:800;color:{C['yellow']}'>Inspector</span>")
        brand.addWidget(name)
        brand.addStretch()
        v.addLayout(brand)
        v.addSpacing(20)
        sec = QLabel("Capture")
        sec.setProperty("role", "section")
        v.addWidget(sec)
        self.btn_open = QPushButton("Open capture file...")
        self.btn_open.setObjectName("primary")
        self.btn_open.clicked.connect(self.open_dialog)
        self.btn_live = QPushButton("Capture live traffic...")
        self.btn_live.clicked.connect(self.live_dialog)
        v.addWidget(self.btn_open)
        v.addWidget(self.btn_live)
        hint = QLabel("You can also drop a .pcap or .pcapng file anywhere on this window.")
        hint.setWordWrap(True)
        hint.setProperty("role", "muted")
        v.addWidget(hint)
        self.src_card, sl = make_card(margins=(16, 12, 16, 12))
        self.src_name = QLabel("")
        self.src_name.setStyleSheet("font-weight:700;")
        self.src_name.setWordWrap(True)
        self.src_info = QLabel("")
        self.src_info.setProperty("role", "muted")
        sl.addWidget(self.src_name)
        sl.addWidget(self.src_info)
        self.src_card.hide()
        v.addWidget(self.src_card)
        v.addStretch()
        note = QLabel("This tool reads IPv4 headers only. It does not look at payloads, and it is not a full "
                      "intrusion detection system.")
        note.setWordWrap(True)
        note.setProperty("role", "muted")
        note.setStyleSheet("font-size:11px;")
        v.addWidget(note)
        return sb

    # ------------------------------------------------------------ main area
    def _build_main(self) -> QWidget:
        host = QWidget()
        v = QVBoxLayout(host)
        v.setContentsMargins(30, 20, 30, 16)
        v.setSpacing(10)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.hide()
        v.addWidget(self.progress)
        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_landing())
        self.stack.addWidget(self._build_dashboard())
        v.addWidget(self.stack, 1)
        return host

    def _build_landing(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(0, 8, 8, 20)
        v.setSpacing(22)
        hero = QHBoxLayout()
        hero.setSpacing(34)
        left = QVBoxLayout()
        left.setSpacing(14)
        title = QLabel(f"See what every packet header is <span style='color:{C['orange']}'>saying.</span>")
        title.setWordWrap(True)
        title.setStyleSheet("font-size:40px; font-weight:800;")
        body = QLabel("Load a capture. The app checks each IPv4 header against 19 rules, marks what looks wrong, "
                      "and explains it in plain words, with the fix.")
        body.setWordWrap(True)
        body.setProperty("role", "muted")
        body.setStyleSheet("font-size:15px;")
        steps = QHBoxLayout()
        for i, t in enumerate(("Open a .pcap", "Inspect the header", "Ask in plain English"), 1):
            chip = QFrame()
            chip.setObjectName("chip")
            cl = QHBoxLayout(chip)
            cl.setContentsMargins(14, 8, 14, 8)
            cl.addWidget(QLabel(f"<b style='color:{C['orange']}'>{i}</b>  {t}"))
            steps.addWidget(chip)
        steps.addStretch()
        cta = QPushButton("Open capture file...")
        cta.setObjectName("primary")
        cta.setFixedWidth(220)
        cta.clicked.connect(self.open_dialog)
        left.addStretch()
        left.addWidget(title)
        left.addWidget(body)
        left.addLayout(steps)
        left.addSpacing(6)
        left.addWidget(cta)
        left.addStretch()
        hero.addLayout(left, 5)
        hero.addWidget(HeaderDiagram(), 6)
        v.addLayout(hero)
        head = QLabel("What gets checked")
        head.setProperty("role", "title")
        v.addWidget(head)
        grid = QGridLayout()
        grid.setSpacing(12)
        for i, r in enumerate(RULES.values()):
            card, cl = make_card(margins=(16, 12, 16, 14))
            row = QHBoxLayout()
            t = QLabel(r["title"])
            t.setStyleSheet("font-weight:700;")
            t.setWordWrap(True)
            row.addWidget(t, 1)
            row.addWidget(pill_label(r["level"]))
            cl.addLayout(row)
            s = QLabel(r["summary"])
            s.setWordWrap(True)
            s.setProperty("role", "muted")
            cl.addWidget(s)
            cl.addStretch()
            grid.addWidget(card, i // 3, i % 3)
        v.addLayout(grid)
        v.addStretch()
        return scroll_wrap(page)

    def _build_dashboard(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(14)
        stats = QHBoxLayout()
        stats.setSpacing(14)
        self.s_packets, self.s_senders = StatCard("IPv4 packets"), StatCard("Unique senders")
        self.s_flagged, self.s_top = StatCard("Flagged packets"), StatCard("Highest severity")
        for s in (self.s_packets, self.s_senders, self.s_flagged, self.s_top):
            stats.addWidget(s)
        v.addLayout(stats)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._tab_overview(), "Overview")
        self.tabs.addTab(self._tab_packets(), "Packets")
        self.tabs.addTab(self._tab_inspector(), "Inspector")
        self.tabs.addTab(self._tab_ask(), "Ask")
        self.tabs.addTab(self._tab_report(), "Report")
        v.addWidget(self.tabs, 1)
        return page

    # ------------------------------------------------------------ tabs
    def _tab_overview(self) -> QWidget:
        inner = QWidget()
        v = QVBoxLayout(inner)
        v.setContentsMargins(0, 4, 8, 12)
        v.setSpacing(14)
        card, cl = make_card(margins=(22, 18, 22, 18))
        row = QHBoxLayout()
        row.setSpacing(24)
        self.ring = Ring()
        row.addWidget(self.ring)
        col = QVBoxLayout()
        t = QLabel("Summary")
        t.setProperty("role", "title")
        self.summary = QLabel("")
        self.summary.setWordWrap(True)
        self.summary.setStyleSheet("font-size:14px; line-height:150%;")
        col.addWidget(t)
        col.addWidget(self.summary)
        row.addLayout(col, 1)
        cl.addLayout(row)
        v.addWidget(card)

        self.time_card, tl = make_card("Traffic over time")
        self.time_chart = BarChart(stacked=True, height=220)
        tl.addWidget(self.time_chart)
        v.addWidget(self.time_card)

        r1 = QHBoxLayout()
        r1.setSpacing(14)
        c, l = make_card("Protocols")
        self.donut = Donut()
        l.addWidget(self.donut)
        r1.addWidget(c)
        c, l = make_card("Findings by severity")
        self.sev_chart = BarChart(height=230)
        l.addWidget(self.sev_chart)
        r1.addWidget(c)
        v.addLayout(r1)

        r2 = QHBoxLayout()
        r2.setSpacing(14)
        c, l = make_card("TTL values")
        self.ttl_chart = BarChart(height=230)
        l.addWidget(self.ttl_chart)
        r2.addWidget(c)
        c, l = make_card("Most common findings")
        self.find_chart = BarChart(horizontal=True, height=230)
        l.addWidget(self.find_chart)
        r2.addWidget(c)
        v.addLayout(r2)

        c, l = make_card("Busiest senders")
        self.senders = PacketTable(SENDER_COLS, [160, 90, 90, 150, 300], sort_col=None)
        self.senders.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        l.addWidget(self.senders)
        v.addWidget(c)
        v.addStretch()
        return scroll_wrap(inner)

    def _tab_packets(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(0, 6, 0, 0)
        v.setSpacing(10)
        bar = QHBoxLayout()
        bar.setSpacing(10)
        self.f_sev, self.f_proto = QComboBox(), QComboBox()
        self.f_sev.addItems(["All severities"] + [s.capitalize() for s in SEV_ORDER])
        self.f_search = QLineEdit()
        self.f_search.setPlaceholderText("Search by address, for example 192.168.1")
        self.f_count = QLabel("")
        self.f_count.setProperty("role", "muted")
        for w in (self.f_sev, self.f_proto):
            w.setMinimumWidth(170)
            w.currentIndexChanged.connect(self.apply_filter)
        self.f_search.textChanged.connect(self.apply_filter)
        bar.addWidget(self.f_sev)
        bar.addWidget(self.f_proto)
        bar.addWidget(self.f_search, 1)
        bar.addWidget(self.f_count)
        v.addLayout(bar)
        self.table = PacketTable(PKT_COLS, PKT_WIDTHS)
        self.table.doubleClicked.connect(lambda idx: self.goto_packet(self.table.packet_at(idx)))
        v.addWidget(self.table, 1)
        tip = QLabel("Double-click a row to open it in the Inspector. Click a column heading to sort.")
        tip.setProperty("role", "muted")
        v.addWidget(tip)
        return page

    def _tab_inspector(self) -> QWidget:
        inner = QWidget()
        v = QVBoxLayout(inner)
        v.setContentsMargins(0, 6, 8, 12)
        v.setSpacing(14)
        top = QHBoxLayout()
        top.setSpacing(10)
        lab = QLabel("Packet number")
        lab.setProperty("role", "muted")
        self.spin = QSpinBox()
        self.spin.setRange(1, 1)
        self.spin.setFixedWidth(120)
        self.spin.valueChanged.connect(self.show_packet)
        self.jump = QComboBox()
        self.jump.setMinimumWidth(380)
        self.jump.activated.connect(self._jump)
        top.addWidget(lab)
        top.addWidget(self.spin)
        top.addSpacing(12)
        top.addWidget(self.jump)
        top.addStretch()
        v.addLayout(top)
        mid = QHBoxLayout()
        mid.setSpacing(14)
        c, l = make_card()
        head = QHBoxLayout()
        self.insp_title = QLabel("Header")
        self.insp_title.setProperty("role", "title")
        head.addWidget(self.insp_title)
        self.pill_box = QHBoxLayout()
        head.addLayout(self.pill_box)
        head.addStretch()
        l.addLayout(head)
        self.diagram = HeaderDiagram()
        l.addWidget(self.diagram)
        cap = QLabel("Boxes with a glowing border raised a finding. Hover over one to see why.")
        cap.setProperty("role", "muted")
        l.addWidget(cap)
        mid.addWidget(c, 3)
        c, l = make_card("In plain English")
        self.story = QLabel("")
        self.story.setWordWrap(True)
        self.story.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.story.setStyleSheet("font-size:14px;")
        l.addWidget(self.story)
        l.addStretch()
        mid.addWidget(c, 2)
        v.addLayout(mid)
        self.find_head = QLabel("Findings")
        self.find_head.setProperty("role", "title")
        v.addWidget(self.find_head)
        self.find_box = QVBoxLayout()
        self.find_box.setSpacing(10)
        v.addLayout(self.find_box)
        v.addStretch()
        return scroll_wrap(inner)

    def _tab_ask(self) -> QWidget:
        page = QWidget()
        h = QHBoxLayout(page)
        h.setContentsMargins(0, 6, 0, 0)
        h.setSpacing(14)
        c, l = make_card("Find packets")
        cap = QLabel("Type what you are looking for in everyday words.")
        cap.setProperty("role", "muted")
        l.addWidget(cap)
        chips = QGridLayout()
        chips.setSpacing(8)
        for i, ex in enumerate(EXAMPLES):
            b = QPushButton(ex)
            b.setObjectName("chipbtn")
            b.clicked.connect(lambda _=False, t=ex: self._example(t))
            chips.addWidget(b, i // 3, i % 3)
        l.addLayout(chips)
        self.ask_edit = QLineEdit()
        self.ask_edit.setPlaceholderText("for example: tcp packets from 10.0.0.5 with ttl under 20")
        self.ask_edit.returnPressed.connect(self.run_query)
        l.addWidget(self.ask_edit)
        self.ask_info = QLabel("")
        self.ask_info.setWordWrap(True)
        self.ask_info.setTextFormat(Qt.TextFormat.RichText)
        l.addWidget(self.ask_info)
        self.ask_table = PacketTable(ASK_COLS, ASK_WIDTHS)
        self.ask_table.doubleClicked.connect(lambda idx: self.goto_packet(self.ask_table.packet_at(idx)))
        l.addWidget(self.ask_table, 1)
        h.addWidget(c, 3)
        c, l = make_card("Learn about a header field")
        cap = QLabel("Ask a question such as \"what is TTL?\" or \"why do fragments matter?\"")
        cap.setProperty("role", "muted")
        cap.setWordWrap(True)
        l.addWidget(cap)
        self.learn_edit = QLineEdit()
        self.learn_edit.setPlaceholderText("what does the checksum do?")
        self.learn_edit.returnPressed.connect(self.run_learn)
        l.addWidget(self.learn_edit)
        box = QWidget()
        self.learn_box = QVBoxLayout(box)
        self.learn_box.setContentsMargins(0, 0, 6, 0)
        self.learn_box.setSpacing(10)
        self.learn_box.addStretch()
        l.addWidget(scroll_wrap(box), 1)
        h.addWidget(c, 2)
        return page

    def _tab_report(self) -> QWidget:
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(0, 6, 0, 0)
        v.setSpacing(12)
        c, l = make_card("Download your results")
        row = QHBoxLayout()
        row.setSpacing(10)
        for text, fn in (("Report (Markdown)", self.export_md), ("All packets (CSV)", self.export_csv),
                         ("Findings (JSON)", self.export_json)):
            b = QPushButton(text)
            b.clicked.connect(fn)
            row.addWidget(b)
        row.addStretch()
        l.addLayout(row)
        v.addWidget(c)
        self.preview = QTextBrowser()
        v.addWidget(self.preview, 1)
        return page

    # ------------------------------------------------------------ loading
    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()

    def dropEvent(self, e):
        urls = e.mimeData().urls()
        if urls:
            self.open_path(urls[0].toLocalFile())

    def open_dialog(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open a capture file", "", "Packet captures (*.pcap *.pcapng *.cap);;All files (*)")
        if path:
            self.open_path(path)

    def open_path(self, path: str):
        p = Path(path)
        if not p.is_file():
            QMessageBox.warning(self, "File not found", f"Cannot find {path}")
            return
        self._run(lambda: analyze.analyze(extract.load_pcap_bytes(p.read_bytes())), p.name)

    def live_dialog(self):
        dlg = LiveDialog(self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            n, s, i = dlg.count.value(), dlg.seconds.value(), dlg.iface.text().strip()
            self._run(lambda: analyze.analyze(extract.capture_live(n, s, i)), "Live capture")

    def _run(self, fn, source: str):
        if self.worker is not None and self.worker.isRunning():
            return
        self.progress.show()
        self.btn_open.setEnabled(False)
        self.btn_live.setEnabled(False)
        self.worker = Worker(fn, source)
        self.worker.done.connect(self._on_done)
        self.worker.failed.connect(self._on_fail)
        self.worker.start()

    def _busy_off(self):
        self.progress.hide()
        self.btn_open.setEnabled(True)
        self.btn_live.setEnabled(True)

    def _on_fail(self, msg: str):
        self._busy_off()
        QMessageBox.warning(self, "Could not load", msg)

    def _on_done(self, df: pd.DataFrame, source: str):
        self._busy_off()
        if df.empty:
            QMessageBox.information(self, "No IPv4 packets", "No IPv4 packets were found. IPv6 and other packet types are skipped.")
            return
        self.set_data(df, source)

    # ------------------------------------------------------------ fill the UI
    def set_data(self, df: pd.DataFrame, source: str):
        self.df, self.source = df, source
        n = len(df)
        flagged = int((df["severity"] != "none").sum())
        top = max(df["severity"], key=RANK.get)
        self.src_name.setText(source)
        self.src_info.setText(f"{n:,} IPv4 packets")
        self.src_card.show()
        self.s_packets.set(f"{n:,}", "IPv4 packets", C["orange"])
        self.s_senders.set(f"{df['src_ip'].nunique():,}", "Unique senders", C["yellow"])
        self.s_flagged.set(f"{flagged:,}", f"Flagged packets ({flagged / n:.0%})", SEV["medium"] if flagged else C["ok"])
        self.s_top.set(top.capitalize() if top != "none" else "Clean", "Highest severity", SEV[top] if top != "none" else C["ok"])
        self._fill_overview(df, flagged)
        self.f_proto.blockSignals(True)
        self.f_proto.clear()
        self.f_proto.addItems(["All protocols"] + sorted(df["protocol"].unique()))
        self.f_proto.blockSignals(False)
        self.f_sev.blockSignals(True)
        self.f_sev.setCurrentIndex(0)
        self.f_sev.blockSignals(False)
        self.f_search.clear()
        self.apply_filter()
        self.spin.blockSignals(True)
        self.spin.setRange(int(df["packet_no"].min()), int(df["packet_no"].max()))
        self.spin.blockSignals(False)
        self.jump.clear()
        self.jump.addItem("Jump to a flagged packet...")
        risky = df[df["risk"] > 0].sort_values(["risk", "packet_no"], ascending=[False, True]).head(300)
        for r in risky.itertuples():
            self.jump.addItem(f"#{r.packet_no}   {r.src_ip} to {r.dst_ip}   {r.protocol}   {r.severity}", int(r.packet_no))
        first = int(risky["packet_no"].iloc[0]) if len(risky) else int(df["packet_no"].min())
        self.spin.setValue(first)
        self.show_packet(first)
        self.ask_edit.clear()
        self.ask_info.clear()
        self.ask_table.set_frame(df.head(0))
        self.preview.setMarkdown(nlp.build_report(df))
        self.stack.setCurrentIndex(1)

    def _fill_overview(self, df: pd.DataFrame, flagged: int):
        clean = 100 * (1 - flagged / len(df))
        self.ring.set(clean, C["ok"] if clean >= 90 else SEV["medium"] if clean >= 70 else SEV["high"])
        self.summary.setText(nlp.summarize_capture(df))
        span = float(df["time"].max() - df["time"].min())
        self.time_card.setVisible(span >= 2)
        if span >= 2:
            t = (df["time"] - df["time"].min()).to_numpy()
            bad = (df["severity"] != "none").to_numpy()
            bins = np.linspace(0, span, 41)
            self.time_chart.set_data([f"{b:.0f}s" for b in bins[:-1]],
                                     [("Clean", np.histogram(t[~bad], bins)[0].tolist(), C["orange"]),
                                      ("Flagged", np.histogram(t[bad], bins)[0].tolist(), "#FF4D4F")], label_every=8)
        counts = df["protocol"].value_counts()
        items = [(p, int(c), SEQ[i]) for i, (p, c) in enumerate(counts.head(5).items())]
        if len(counts) > 5:
            items.append(("Other", int(counts.iloc[5:].sum()), SEQ[5]))
        self.donut.set_data(items, f"{len(df):,}")
        sev = df["severity"].value_counts().reindex(SEV_ORDER, fill_value=0)
        self.sev_chart.set_data([s.capitalize() for s in SEV_ORDER], [("Packets", sev.tolist(), C["orange"])],
                                bar_colors=[SEV[s] for s in SEV_ORDER])
        edges = list(range(0, 264, 8))
        self.ttl_chart.set_data([str(b) for b in edges[:-1]],
                                [("Packets", np.histogram(df["ttl"], edges)[0].tolist(), C["orange"])], label_every=4)
        tally: dict[str, int] = {}
        for fs in df["findings"]:
            for f in fs:
                tally[RULES[f.rule]["title"]] = tally.get(RULES[f.rule]["title"], 0) + 1
        top = sorted(tally.items(), key=lambda kv: kv[1], reverse=True)[:8]
        self.find_chart.setMinimumHeight(max(230, 34 * len(top) + 16))
        self.find_chart.set_data([k for k, _ in top], [("Packets", [v for _, v in top], C["orange"])])
        senders = (df.groupby("src_ip").agg(packets=("packet_no", "count"), flagged=("severity", lambda s: int((s != "none").sum())),
                                            highest_risk=("risk", "max"), protocols=("protocol", lambda s: ", ".join(sorted(set(s)))))
                   .sort_values("packets", ascending=False).head(10).reset_index())
        self.senders.set_frame(senders)
        self.senders.sortByColumn(1, Qt.SortOrder.DescendingOrder)
        self.senders.setFixedHeight(len(senders) * 40 + 46)

    # ------------------------------------------------------------ packets tab
    def apply_filter(self, *_):
        if self.df is None:
            return
        df = self.df
        mask = pd.Series(True, index=df.index)
        if self.f_sev.currentIndex() > 0:
            mask &= df["severity"] == SEV_ORDER[self.f_sev.currentIndex() - 1]
        if self.f_proto.currentIndex() > 0:
            mask &= df["protocol"] == self.f_proto.currentText()
        text = self.f_search.text().strip()
        if text:
            mask &= df["src_ip"].str.contains(text, regex=False) | df["dst_ip"].str.contains(text, regex=False)
        view = df[mask]
        self.f_count.setText(f"{len(view):,} of {len(df):,} packets")
        self.table.set_frame(view)

    # ------------------------------------------------------------ inspector
    def goto_packet(self, no: int):
        self.tabs.setCurrentIndex(2)
        self.spin.setValue(no)
        self.show_packet(no)

    def _jump(self, i: int):
        no = self.jump.itemData(i)
        if no:
            self.spin.setValue(int(no))

    def show_packet(self, no: int):
        if self.df is None:
            return
        rows = self.df[self.df["packet_no"] == no]
        clear_layout(self.find_box)
        clear_layout(self.pill_box)
        if rows.empty:
            self.diagram.set_packet(None)
            self.story.setText(f"Packet {no} is not an IPv4 packet in this capture (it may be IPv6, ARP or another type).")
            self.insp_title.setText(f"Header of packet {no}")
            self.find_head.hide()
            return
        row = rows.iloc[0]
        self.insp_title.setText(f"Header of packet {no}")
        self.pill_box.addWidget(pill_label(row["severity"], "Clean" if row["severity"] == "none" else None))
        self.diagram.set_packet(row)
        self.story.setText(nlp.describe_packet(row))
        self.find_head.setVisible(bool(row["findings"]))
        for e in nlp.explain_findings(row["findings"]):
            self.find_box.addWidget(finding_card(e))

    # ------------------------------------------------------------ ask tab
    def _example(self, text: str):
        self.ask_edit.setText(text)
        self.run_query()

    def run_query(self):
        q = self.ask_edit.text().strip()
        if not q or self.df is None:
            return
        res = nlp.parse_query(q, self.df)
        if not res.understood:
            self.ask_info.setText(f"<span style='color:{SEV['medium']}'>I could not find a filter in that sentence. Try a "
                                  "protocol (TCP, UDP, ICMP), a field such as TTL or size with a number, an address, "
                                  "or a word like suspicious or fragmented.</span>")
            self.ask_table.set_frame(self.df.head(0))
            return
        hits = self.df[res.mask]
        self.ask_info.setText(f"Showing packets where <b>{html.escape(res.description)}</b>. Found <b>{len(hits):,}</b>.")
        self.ask_table.set_frame(hits.head(1000))

    def run_learn(self):
        q = self.learn_edit.text().strip()
        if not q:
            return
        while self.learn_box.count() > 1:
            item = self.learn_box.takeAt(0)
            w = item.widget()
            if w is not None:
                w.setParent(None)
                w.deleteLater()
        answers = self.kb.ask(q)
        if not answers:
            lab = QLabel("I found nothing on that. Try a field name such as TTL, flags, checksum, protocol or fragment.")
            lab.setWordWrap(True)
            lab.setProperty("role", "muted")
            self.learn_box.insertWidget(0, lab)
        for i, a in enumerate(answers):
            col = SEV.get(a.get("level", "none"), C["orange"]) if a["kind"] == "rule" else C["orange"]
            self.learn_box.insertWidget(i, _knowledge(a, col))

    # ------------------------------------------------------------ export
    def _save(self, name: str, flt: str, text: str):
        if self.df is None:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Save file", name, flt)
        if path:
            Path(path).write_text(text, encoding="utf-8")

    def export_md(self):
        if self.df is not None:
            self._save("header_report.md", "Markdown (*.md)", nlp.build_report(self.df))

    def export_csv(self):
        if self.df is not None:
            self._save("packet_headers.csv", "CSV (*.csv)", self.df.drop(columns=["findings", "rules"]).to_csv(index=False))

    def export_json(self):
        if self.df is None:
            return
        data = [{"packet_no": int(r.packet_no), "src_ip": r.src_ip, "dst_ip": r.dst_ip, "risk": int(r.risk),
                 "findings": nlp.explain_findings(r.findings)} for r in self.df[self.df["severity"] != "none"].itertuples()]
        self._save("findings.json", "JSON (*.json)", json.dumps(data, indent=2))
