"""Clock helpers shared across modules."""

from __future__ import annotations

import time


def now_ms() -> int:
    """The current Unix time in whole milliseconds."""
    return int(time.time() * 1000)


def now_ms_float() -> float:
    """The current Unix time in milliseconds, keeping the fraction."""
    return time.time() * 1000
