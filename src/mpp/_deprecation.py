"""Deprecation warnings attributed to the caller's code, not to this package."""

from __future__ import annotations

import sys
import warnings
from pathlib import Path

_PACKAGE_DIR = str(Path(__file__).resolve().parent)


def warn_deprecated(message: str) -> None:
    """Warn with a :class:`DeprecationWarning` that points at the first frame outside ``mpp``.

    A fixed ``stacklevel`` would blame ``mpp`` internals whenever a public factory builds the
    object that warns, and Python hides a ``DeprecationWarning`` raised outside ``__main__``.
    """
    level = 1
    frame = sys._getframe(1)  # pyright: ignore[reportPrivateUsage]
    # A dataclass's generated ``__init__`` reports the file name ``<string>``.
    while frame.f_back is not None and (
        frame.f_code.co_filename.startswith(_PACKAGE_DIR) or frame.f_code.co_filename == "<string>"
    ):
        frame = frame.f_back
        level += 1
    warnings.warn(message, DeprecationWarning, stacklevel=level + 1)
