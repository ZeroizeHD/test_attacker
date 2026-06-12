import os
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Callable, Optional

MAX_THREADS: int = 1000
MAX_DURATION: int = 3600  # 1 hour ceiling

ProgressCallback = Callable[[int], None]


@dataclass
class AttackConfig:
    target_ip: str
    target_port: int
    duration: int        # seconds
    thread_count: int
    protocol: str = "TCP"   # "TCP" | "UDP" (used by SynFloodEngine)

    def __post_init__(self) -> None:
        if not self.target_ip:
            raise ValueError("target_ip must not be empty")
        if not (1 <= self.target_port <= 65535):
            raise ValueError(f"target_port out of range: {self.target_port}")
        if self.thread_count < 1 or self.thread_count > MAX_THREADS:
            raise ValueError(f"thread_count must be 1–{MAX_THREADS}")
        if self.duration < 1 or self.duration > MAX_DURATION:
            raise ValueError(f"duration must be 1–{MAX_DURATION}s")


class AttackEngine(ABC):
    """UI-agnostic base for every attack vector.

    Engines report progress (0-100) via the callback; they never touch
    any UI widget directly.  The dependency direction is:
      core.AttackEngine  ←  engines.*  ←  gui/cli
    """

    def __init__(
        self,
        config: AttackConfig,
        on_progress: Optional[ProgressCallback] = None,
    ) -> None:
        self._config = config
        self._on_progress: ProgressCallback = on_progress or (lambda _: None)
        self._stop_event = threading.Event()
        self._running = False

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @abstractmethod
    def start(self) -> None:
        """Launch all worker threads. Returns immediately."""

    def stop(self) -> None:
        """Signal all workers to halt."""
        self._stop_event.set()
        self._running = False

    @property
    def is_running(self) -> bool:
        return self._running

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _report(self, pct: int) -> None:
        self._on_progress(min(100, max(0, pct)))
