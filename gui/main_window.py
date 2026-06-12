"""Unified GUI shell — QTabWidget vector selector.

Current tabs
------------
  Tab 0 : SYN / UDP Flood  (Phase 1)
  Tab 1 : TLS Flood         (Phase 2 — placeholder)
  Tab 2 : CC / HTTP Flood   (Phase 3 — placeholder)
"""

import logging
import sys

from PyQt5 import QtWidgets

from stress.gui.pages.syn_page import SynFloodPage
from stress.gui.pages.tls_page import TlsFloodPage
from stress.gui.pages.cc_page import CcFloodPage

log = logging.getLogger(__name__)


class _PlaceholderPage(QtWidgets.QWidget):
    """Temporary stand-in for engines not yet ported."""

    def __init__(self, label: str) -> None:
        super().__init__()
        lyt = QtWidgets.QVBoxLayout(self)
        lyt.addStretch()
        lbl = QtWidgets.QLabel(f"⏳  {label}\n(not yet implemented)")
        lbl.setStyleSheet("color: gray; font-size: 14px;")
        lbl.setAlignment(__import__("PyQt5.QtCore", fromlist=["Qt"]).Qt.AlignCenter)
        lyt.addWidget(lbl)
        lyt.addStretch()


class MainWindow(QtWidgets.QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Stress Attacker — Multi-Vector Flood Suite")
        self.setMinimumSize(500, 440)
        self._build_ui()

    def _build_ui(self) -> None:
        central = QtWidgets.QWidget()
        self.setCentralWidget(central)
        root = QtWidgets.QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)

        # ── toolbar: verbose logging toggle ──────────────────────────
        toolbar = self.addToolBar("Options")
        toolbar.setMovable(False)
        self._verbose_action = QtWidgets.QAction("Verbose Logging", self)
        self._verbose_action.setCheckable(True)
        self._verbose_action.setChecked(False)
        self._verbose_action.setToolTip(
            "Show debug logs in console — uncheck for better performance during attacks"
        )
        self._verbose_action.toggled.connect(self._toggle_logging)
        toolbar.addAction(self._verbose_action)

        # ── vector selector ──────────────────────────────────────────
        self.tabs = QtWidgets.QTabWidget()
        self.tabs.addTab(SynFloodPage(), "SYN / UDP Flood")
        self.tabs.addTab(TlsFloodPage(), "TLS Flood")
        self.tabs.addTab(CcFloodPage(), "CC Flood")
        root.addWidget(self.tabs)

        # ── status bar ───────────────────────────────────────────────
        self.statusBar().showMessage(
            "⚠  Authorized use only — target only assets you own or have written permission to test."
        )

    def _toggle_logging(self, enabled: bool) -> None:
        logging.getLogger().setLevel(logging.DEBUG if enabled else logging.WARNING)


def run() -> None:
    logging.basicConfig(
        level=logging.WARNING,
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )
    # basicConfig is no-op if handlers already exist; force the level regardless
    logging.getLogger().setLevel(logging.WARNING)
    app = QtWidgets.QApplication(sys.argv)
    win = MainWindow()
    win.show()
    sys.exit(app.exec_())
