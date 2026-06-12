"""Shared concurrency helpers used by every engine."""

import logging
import threading
import time
from typing import Callable

log = logging.getLogger(__name__)


def progress_loop(
    stop_event: threading.Event,
    duration: float,
    callback: Callable[[int], None],
) -> None:
    """Run inside a daemon thread.

    Emits 0-99 every 100 ms while the attack is live, then emits 100
    when duration elapses or stop_event fires early.
    The callback is always called with 100 exactly once at exit.
    """
    start = time.monotonic()
    while not stop_event.is_set():
        elapsed = time.monotonic() - start
        if elapsed >= duration:
            break
        pct = int((elapsed / duration) * 100)
        callback(pct)
        time.sleep(0.1)
    callback(100)
    log.debug("progress_loop finished (duration=%.1fs)", duration)
