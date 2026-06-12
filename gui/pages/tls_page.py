"""TLS Handshake Flood parameter panel — mirrors TLS_Flood/tls_attacker_qt.py UI."""

import logging

from PyQt5 import QtCore, QtWidgets

from stress.core.interface import AttackConfig, MAX_DURATION, MAX_THREADS
from stress.engines.tls_flood import TlsFloodEngine
from stress.net.target import resolve_target

log = logging.getLogger(__name__)


class TlsFloodPage(QtWidgets.QWidget):
    """Parameter panel for the TLS handshake flood vector."""

    _sig_progress = QtCore.pyqtSignal(int)

    def __init__(self, parent: QtWidgets.QWidget | None = None) -> None:
        super().__init__(parent)
        self._engine: TlsFloodEngine | None = None
        self._sig_progress.connect(self._on_progress)
        self._build_ui()

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------

    def _build_ui(self) -> None:
        form = QtWidgets.QFormLayout(self)
        form.setContentsMargins(16, 16, 16, 16)
        form.setSpacing(10)

        # Input type selector (IP/Host ↔ URL)
        self.input_type_combo = QtWidgets.QComboBox()
        self.input_type_combo.addItems(["IP / Host", "URL"])
        self.input_type_combo.currentTextChanged.connect(self._on_input_type_changed)
        form.addRow("Input Type:", self.input_type_combo)

        # Target (IP / host / URL)
        self.target_edit = QtWidgets.QLineEdit()
        self.target_edit.setPlaceholderText("e.g. 192.168.1.1")
        form.addRow("Target:", self.target_edit)

        # Target Port (default 443; used in IP / Host mode, URL mode derives it)
        self.port_spin = QtWidgets.QSpinBox()
        self.port_spin.setRange(1, 65535)
        self.port_spin.setValue(443)
        form.addRow("Target Port:", self.port_spin)

        # Duration
        self.dur_spin = QtWidgets.QSpinBox()
        self.dur_spin.setRange(1, MAX_DURATION)
        self.dur_spin.setValue(30)
        self.dur_spin.setSuffix(f" s  (max {MAX_DURATION})")
        form.addRow("Duration:", self.dur_spin)

        # Threads
        self.thr_spin = QtWidgets.QSpinBox()
        self.thr_spin.setRange(1, MAX_THREADS)
        self.thr_spin.setValue(10)
        self.thr_spin.setSuffix(f"  (max {MAX_THREADS})")
        form.addRow("Threads:", self.thr_spin)

        # Verify SSL checkbox
        self.verify_chk = QtWidgets.QCheckBox("Verify SSL certificate")
        self.verify_chk.setChecked(False)
        self.verify_chk.setToolTip(
            "Uncheck for lab targets with self-signed certificates (default).\n"
            "Check only when testing against a CA-signed certificate."
        )
        form.addRow("SSL:", self.verify_chk)

        # Start / Stop
        btn_row = QtWidgets.QHBoxLayout()
        self.start_btn = QtWidgets.QPushButton("▶  Start Attack")
        self.start_btn.clicked.connect(self._start)
        self.stop_btn = QtWidgets.QPushButton("■  Stop")
        self.stop_btn.clicked.connect(self._stop)
        self.stop_btn.setEnabled(False)
        btn_row.addWidget(self.start_btn)
        btn_row.addWidget(self.stop_btn)
        form.addRow(btn_row)

        # Progress bar
        self.progress_bar = QtWidgets.QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)
        form.addRow("Progress:", self.progress_bar)

        # Status
        self.status_lbl = QtWidgets.QLabel("Ready")
        form.addRow(self.status_lbl)

    # ------------------------------------------------------------------
    # Slots
    # ------------------------------------------------------------------

    def _start(self) -> None:
        text = self.target_edit.text().strip()
        if not text:
            QtWidgets.QMessageBox.warning(self, "Input Error", "Target is required.")
            return

        mode = "url" if self.input_type_combo.currentText() == "URL" else "ip"
        try:
            rt = resolve_target(
                text,
                mode=mode,
                default_port=self.port_spin.value(),
                default_scheme="https",
                resolve_dns=True,
            )
        except ValueError as exc:
            QtWidgets.QMessageBox.warning(self, "Target Error", str(exc))
            return

        try:
            cfg = AttackConfig(
                target_ip=rt.ip,
                target_port=rt.port,
                duration=self.dur_spin.value(),
                thread_count=self.thr_spin.value(),
            )
        except ValueError as exc:
            QtWidgets.QMessageBox.warning(self, "Config Error", str(exc))
            return

        self._engine = TlsFloodEngine(
            cfg,
            on_progress=self._sig_progress.emit,
            verify_ssl=self.verify_chk.isChecked(),
        )
        self._engine.start()

        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.progress_bar.setValue(0)
        self.status_lbl.setText(
            f"TLS-flooding {rt.ip}:{rt.port} …"
        )

    def _stop(self) -> None:
        if self._engine:
            self._engine.stop()
        self._reset_ui(done=False)

    @QtCore.pyqtSlot(int)
    def _on_progress(self, pct: int) -> None:
        self.progress_bar.setValue(pct)
        if pct >= 100:
            self._reset_ui(done=True)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _reset_ui(self, *, done: bool) -> None:
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.status_lbl.setText("Complete (100%)" if done else "Stopped")

    def _on_input_type_changed(self, mode: str) -> None:
        is_url = mode == "URL"
        # In URL mode the port comes from the URL itself.
        self.port_spin.setEnabled(not is_url)
        self.target_edit.setPlaceholderText(
            "e.g. https://192.168.1.1:443/path" if is_url else "e.g. 192.168.1.1"
        )
