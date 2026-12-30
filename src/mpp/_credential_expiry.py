"""Expiry grace for credentials a server method can prove were paid in time (mppx).

A method may keep accepting some credentials for a bounded time after their challenge
expires: for a payment it can prove completed before the expiry, whose credential only
arrived later. The method enforces that proof itself; the generic expiry checks only
leave it room to.

Only a challenge issued while the method allows a grace gets one: issuance marks it in its
HMAC-bound opaque metadata (:data:``EXPIRY_GRACE_KEY``), so a challenge issued without the
mark, by an earlier release or with no grace configured, is rejected at its expiry.

A custom method sets ``ServerMethod(credential_grace_ms=...)``, whose length the mark binds
(``ms=60000``): a credential gets the shorter of that and the method's current one. The Tempo
charge keeps its own mark, without a length, and decides per credential.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from typing import Any, TypeVar, cast

from mpp import Credential
from mpp._parsing import ParseError, _b64_decode

EXPIRY_GRACE_KEY = "_mppx_expiry_grace"
"""Reserved opaque metadata key marking a challenge whose method accepts some of its
credentials for a while after it expires (mppx). Bound by the challenge HMAC."""

EXPIRY_GRACE_VERSION = "2"
"""Expiry grace marker value this release issues. Earlier releases issued ``"1"`` and held only
Zone withdrawal claims through the grace, so only ``"2"`` grants the grace to ``hash``
credentials (mppx)."""

GraceFn = Callable[[Credential], float]
"""Seconds after its challenge expires that a method still accepts a credential."""


MAX_GRACE_MS = 2**53 - 1
"""Longest grace a marker binds: the largest integer every SDK reads exactly."""

_BOUND_GRACE = re.compile(r"ms=([0-9]{1,16})")

_T = TypeVar("_T")


def _marker(grace: bool | int) -> str | None:
    """The marker for a grace: its length in milliseconds when the challenge binds one, else
    this release's version. Earlier releases ignore a marker with a length, so they give none."""
    if grace is True:
        return EXPIRY_GRACE_VERSION
    return f"ms={grace}" if grace else None


def with_expiry_grace(meta: dict[str, str] | None, grace: bool | int) -> dict[str, str] | None:
    """``meta`` with the expiry grace marker, with a length when ``grace`` is one in milliseconds,
    or without any copy of it when ``grace`` is false."""
    rest = {key: value for key, value in (meta or {}).items() if key != EXPIRY_GRACE_KEY}
    marker = _marker(grace)
    if marker is not None:
        return {**rest, EXPIRY_GRACE_KEY: marker}
    if meta is None or EXPIRY_GRACE_KEY not in meta:
        return meta
    return rest or None


def _bound_grace_ms(target: Any) -> int | None:
    """The ``credential_grace_ms`` of a server method, or of the intent that runs it."""
    grace = getattr(target, "_credential_grace_ms", None)
    return grace if type(grace) is int and grace > 0 else None


def issued_grace(target: Any) -> bool | int:
    """The grace challenges ``target`` (a server method or intent) issues are marked for: a bound
    length in milliseconds, one without a length (true), or none (false)."""
    return _bound_grace_ms(target) or getattr(target, "_issue_expiry_grace", False) is True


def issuance_meta(target: Any, meta: dict[str, str] | None) -> dict[str, str] | None:
    """Opaque metadata for a challenge ``target`` (a server method or intent) issues.

    Carries the expiry grace marker when ``target`` allows a grace, and never otherwise.
    """
    return with_expiry_grace(meta, issued_grace(target))


def _expiry_grace(challenge: Any) -> object:
    """The expiry grace marker's value on a challenge, or the echo a credential carries.

    Reads the opaque metadata the challenge HMAC covers: a dict on a challenge, its
    base64url encoding on an echo. Anything unreadable has no marker.
    """
    opaque: object = getattr(challenge, "opaque", None)
    if isinstance(opaque, str):
        try:
            opaque = _b64_decode(opaque)
        except (ParseError, ValueError, TypeError):
            return None
    if not isinstance(opaque, dict):
        return None
    return cast("dict[str, object]", opaque).get(EXPIRY_GRACE_KEY)


def has_expiry_grace(challenge: Any) -> bool:
    """Whether a challenge, or the echo a credential carries, has the expiry grace marker
    from this or an earlier release."""
    return _expiry_grace(challenge) in ("1", EXPIRY_GRACE_VERSION)


def has_hash_expiry_grace(challenge: Any) -> bool:
    """Whether a challenge carries the expiry grace marker this release issues, which an
    earlier release never did: only such a challenge gives a ``hash`` credential a grace
    (mppx ``hasHashExpiryGrace``)."""
    return _expiry_grace(challenge) == EXPIRY_GRACE_VERSION


def _expiry_grace_ms(challenge: Any) -> int | None:
    """The grace in milliseconds a challenge was issued with, when its marker binds a length."""
    marker = _expiry_grace(challenge)
    match = _BOUND_GRACE.fullmatch(marker) if isinstance(marker, str) else None
    return None if match is None else int(match.group(1))


def _shared_grace_ms(target: Any, credential: Credential) -> int | None:
    """The shorter of the ``credential_grace_ms`` of ``target``, if it has one, and the length bound
    to the credential's challenge."""
    bound = _bound_grace_ms(target)
    return None if bound is None else min(bound, _expiry_grace_ms(credential.challenge) or 0)


def grace_of(target: Any, credential: Credential) -> float:
    """The grace ``target`` (a server method or intent) gives ``credential``, in seconds.

    One with a ``credential_grace_ms`` gives the shorter of it and the length bound to the
    challenge. Others give what their ``_credential_grace`` function says, if any, to a challenge
    whose marker has no length. A challenge issued without a marker gets none.
    """
    bound = _shared_grace_ms(target, credential)
    if bound is not None:
        return bound / 1000
    if not has_expiry_grace(credential.challenge):
        return 0.0
    grace = getattr(target, "_credential_grace", None)
    if not callable(grace):
        return 0.0
    try:
        seconds = grace(credential)
    except Exception:  # noqa: BLE001 - a failing grace function grants none
        return 0.0
    if not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or seconds <= 0:
        return 0.0
    return float(seconds)


def prefer_grace(
    candidates: Sequence[_T], credential: Credential, target: Callable[[_T], Any]
) -> list[_T]:
    """Narrow ``candidates`` that accept ``credential`` alike by the grace of their ``target``.

    Keeps those that mark their challenges as the credential's is marked. When none does, as after
    a ``credential_grace_ms`` changed, keeps those that give it the longest grace. The time plays no
    part, so a credential always reaches the same method and its records of used payments (mppx
    ``preferGrace``).
    """
    marker = _expiry_grace(credential.challenge)
    same = [one for one in candidates if _marker(issued_grace(target(one))) == marker]
    if same or not candidates:
        return same

    def grace_ms(one: _T) -> float:
        # Whole milliseconds where bound: seconds would round the longest ones to the same float.
        bound = _shared_grace_ms(target(one), credential)
        return grace_of(target(one), credential) * 1000 if bound is None else bound

    graces = [grace_ms(one) for one in candidates]
    longest = max(graces)
    return [one for one, grace in zip(candidates, graces, strict=True) if grace == longest]


def is_expired(expires: datetime, now: datetime, grace: float = 0.0) -> bool:
    """Whether a challenge expiring at ``expires`` is past its grace of ``grace`` seconds."""
    # Compared as a duration: a long grace can end after the last date Python represents.
    return now - expires >= timedelta(seconds=grace) if grace > 0 else expires <= now
