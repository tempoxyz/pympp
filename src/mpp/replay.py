"""One ledger for server-side replay claims and their settlement outcome.

Every payment method that must accept a Credential once records the claim in the same
place and the same way: `ReplayLedger` wraps an :class:`~mpp.store.AtomicStore`
and keeps each claim under `namespace + key`, with one expiry rule and one set of
transitions:

- :meth:`~ReplayLedger.claim` takes the key for an *owner* until an expiry (`"claimed"`)
  or reports that someone already holds it (`"already"`).
- :meth:`~ReplayLedger.commit` keeps the claim for good after the payment settled: it no
  longer has an owner, so nothing can release it before it expires.
- :meth:`~ReplayLedger.release` frees a claim after a failure that provably moved no funds,
  so the retry the 402 invites can claim it again.
- :meth:`~ReplayLedger.mark_unknown` records that the outcome is not known (a request to the
  processor that timed out, say), which is for Stripe. The claim stays for recovery, and
  :meth:`~ReplayLedger.release` no longer frees it: only :meth:`~ReplayLedger.resolve` (settled
  or not) or the claim's own expiry ends it, and its owner can claim it again to resume.

A Tempo transaction attempt never marks a claim unknown. As in mppx, it releases its claims on
every failure, an ambiguous broadcast included, and a retry recovers through the broadcast record.

The stored value is mppx's replay marker (`{"expires":…,"owner":…,"type":"mppx:replay"}`),
so mppx and the other SDKs read the same keys; an unknown outcome adds a `"state":"unknown"`
member, which they ignore. A value an earlier release wrote at a key (such as a plain
transaction hash) still counts as a committed claim for as long as the store keeps it.

:data:`TEMPO_CHARGE` and the other namespace constants are the key prefixes the SDK has
always used, so existing data keeps blocking.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any, Literal, TypeVar

from mpp.store import (
    AtomicStore,
    Change,
    Store,
    _check_owner,  # pyright: ignore[reportPrivateUsage]
    _decode_marker,  # pyright: ignore[reportPrivateUsage]
    _encode_marker,  # pyright: ignore[reportPrivateUsage]
    _finite,  # pyright: ignore[reportPrivateUsage]
    _future_ms,  # pyright: ignore[reportPrivateUsage]
    _is_claimed,  # pyright: ignore[reportPrivateUsage]
    _require_atomic,  # pyright: ignore[reportPrivateUsage]
    release_claim,
    try_claim,
)

__all__ = [
    "STRIPE_CHARGE",
    "TEMPO_CHARGE",
    "TEMPO_CHARGE_CLIENT",
    "TEMPO_CHARGE_COUNTED",
    "TEMPO_CHARGE_ZONE",
    "TEMPO_PROOF",
    "ClaimResult",
    "ClaimState",
    "ReplayLedger",
]

_T = TypeVar("_T")

ClaimResult = Literal["claimed", "already"]
"""What :meth:`ReplayLedger.claim` reports."""

ClaimState = Literal["claimed", "unknown", "committed"]
"""A live claim's state: held by an in-flight attempt, kept after an unknown outcome, or final."""

TEMPO_CHARGE = "mpp:charge:"
"""Namespace of a Tempo charge transaction hash (`mpp:charge:<hash>`)."""
TEMPO_CHARGE_CLIENT = "mpp:charge-client:"
"""Namespace of the hash of a sponsored transaction as the client signed it."""
TEMPO_CHARGE_COUNTED = "mpp:charge:counted:"
"""Namespace of a hash payment this server verified for a transaction it broadcast."""
TEMPO_CHARGE_ZONE = "mpp:charge:zone:"
"""Namespace of a Zone withdrawal (`mpp:charge:zone:<portal>:<sender tag>`)."""
TEMPO_PROOF = "mppx:charge:proof:"
"""Namespace of a zero-amount proof, keyed by Challenge ID."""
STRIPE_CHARGE = "mppx:stripe:charge:"
"""Namespace of a Stripe charge record, keyed by `0x` and a digest of Challenge and SPT."""

_UNKNOWN = "unknown"


def _marker(expires: float, owner: str | None, *, unknown: bool = False) -> str:
    """The marker to store: mppx's `{"expires","owner","type"}`, plus `state` when unknown."""
    text = _encode_marker(expires, owner)
    if not unknown:
        return text
    marker: dict[str, Any] = json.loads(text)
    return json.dumps(
        {
            "expires": marker["expires"],
            "owner": marker["owner"],
            "state": _UNKNOWN,
            "type": marker["type"],
        },
        separators=(",", ":"),
    )


def _check_extension(expires_at: float | None) -> None:
    """Refuse a non-finite expiry: it would not read back from the stored marker."""
    if expires_at is not None and not _finite(expires_at):
        raise ValueError("Replay claim expires_at must be a finite number.")


def _read(value: Any | None) -> tuple[ClaimState, str | None, float] | None:
    """The live claim *value* holds as `(state, owner, expires)`, or `None` when it holds none.

    A value that is not a replay marker (one an earlier release wrote) is a committed claim.
    """
    if value is None or not _is_claimed(value):
        return None
    marker = _decode_marker(value)
    if marker is None:
        return "committed", None, float("inf")
    owner = marker.get("owner")
    owner = owner if isinstance(owner, str) else None
    expires = float(marker["expires"])
    if owner is None:
        return "committed", None, expires
    if marker.get("state") == _UNKNOWN:
        return "unknown", owner, expires
    return "claimed", owner, expires


class ReplayLedger:
    """Server-side ledger of replay claims over an atomic store.

    Build one per method or intent with the store it was configured with. Every method takes a
    *namespace* (one of this module's constants) and a *key*; the claim lives at
    `namespace + key` in the store.

    Example:
        ledger = ReplayLedger(store)
        if await ledger.claim(TEMPO_CHARGE, tx_hash, owner, expires_at) == "already":
            raise CredentialReplayedError("Transaction hash already used")
        try:
            receipt = await settle()
        except Exception:
            await ledger.release(TEMPO_CHARGE, tx_hash, owner)
            raise
        await ledger.commit(TEMPO_CHARGE, tx_hash, owner)

    Raises:
        TypeError: If *store* is not an :class:`~mpp.store.AtomicStore`.
    """

    def __init__(self, store: Store, *, name: str = "replay ledger") -> None:
        self._store: AtomicStore = _require_atomic(store, name)

    @property
    def store(self) -> AtomicStore:
        """The store holding the claims."""
        return self._store

    async def claim(
        self, namespace: str, key: str, owner: str | None, expires_at: float
    ) -> ClaimResult:
        """Take the claim at `namespace + key` until *expires_at* (Unix milliseconds).

        Returns `"claimed"` when this call took it, or `"already"` when another unexpired
        claim or value holds the key, or *expires_at* has passed. An expired claim counts as
        absent. A claim an earlier attempt of the same *owner* left unknown is resumed:
        it becomes a plain claim again, kept at least until the later of the two expiries.

        Args:
            namespace: The key prefix.
            key: The replay key within the namespace.
            owner: Identifies the attempt that may release or commit the claim. `None` records
                a committed claim that nothing can release.
            expires_at: When the claim lapses, in Unix milliseconds.

        Raises:
            ValueError: When *owner* contains surrogate code points.
            RuntimeError: For an owned claim on a store with `try_claim` but no
                `release_claim` (see :func:`mpp.store.try_claim`).
        """
        full = namespace + key
        if await try_claim(self._store, full, expires_at, owner):
            return "claimed"
        if owner is None:
            return "already"

        def resume(current: Any | None) -> Change[bool]:
            held = _read(current)
            if held is None or held[0] != "unknown" or held[1] != owner:
                return Change.noop(False)
            if not _future_ms(expires_at):
                return Change.noop(False)
            return Change.set(_marker(max(held[2], expires_at), owner), True)

        return "claimed" if await self._store.update(full, resume) else "already"

    async def commit(
        self, namespace: str, key: str, owner: str, *, expires_at: float | None = None
    ) -> bool:
        """Keep *owner*'s claim for good: the payment settled.

        The claim loses its owner, so no :meth:`release` can free it, and lasts until
        *expires_at* when that is later than its current expiry. Works on a claim in progress
        and on one left unknown.

        Returns:
            `True` when this call committed the claim; `False` when *owner* no longer holds
            it (it expired and was taken, or was released), which callers may log.

        Raises:
            ValueError: When *owner* contains surrogate code points or *expires_at* is not finite.
        """
        _check_owner(owner)
        _check_extension(expires_at)

        def commit(current: Any | None) -> Change[bool]:
            held = _read(current)
            if held is None or held[0] == "committed" or held[1] != owner:
                return Change.noop(False)
            return Change.set(_marker(max(held[2], expires_at or 0), None), True)

        return await self._store.update(namespace + key, commit)

    async def release(self, namespace: str, key: str, owner: str) -> None:
        """Free *owner*'s claim after a failure that moved no funds.

        Leaves another owner's claim, a committed claim and a claim left unknown in place.
        """
        full = namespace + key
        held = _read(await self._store.get(full))
        if held is not None and held[0] == "unknown":
            return
        await release_claim(self._store, full, owner)

    async def mark_unknown(
        self, namespace: str, key: str, owner: str, *, expires_at: float | None = None
    ) -> bool:
        """Keep *owner*'s claim because the outcome is unknown, instead of releasing it.

        Use it when the payment may still settle (a timed-out request to the processor), as for
        Stripe; Tempo transactions release their claims instead. :meth:`release` no longer frees
        the claim; the owner later calls :meth:`resolve`, or claims the key again to resume. It
        lasts until *expires_at* when that is later than its current expiry.

        Returns:
            `True` when the claim is now unknown (or already was); `False` when *owner* no
            longer holds it.

        Raises:
            ValueError: When *owner* contains surrogate code points or *expires_at* is not finite.
        """
        _check_owner(owner)
        _check_extension(expires_at)

        def unknown(current: Any | None) -> Change[bool]:
            held = _read(current)
            if held is None or held[0] == "committed" or held[1] != owner:
                return Change.noop(False)
            if held[0] == "unknown" and (expires_at is None or expires_at <= held[2]):
                return Change.noop(True)
            return Change.set(_marker(max(held[2], expires_at or 0), owner, unknown=True), True)

        return await self._store.update(namespace + key, unknown)

    async def resolve(self, namespace: str, key: str, owner: str, *, settled: bool) -> bool:
        """End an unknown outcome once it is known: commit the claim or release it.

        Returns:
            `True` when *owner* held an unknown claim and it is now committed (*settled*) or
            released; `False` otherwise (nothing changes).
        """
        _check_owner(owner)

        def resolve(current: Any | None) -> Change[bool]:
            held = _read(current)
            if held is None or held[0] != "unknown" or held[1] != owner:
                return Change.noop(False)
            if settled:
                return Change.set(_marker(held[2], None), True)
            return Change.delete(True)

        return await self._store.update(namespace + key, resolve)

    async def state(self, namespace: str, key: str) -> ClaimState | None:
        """The live claim's state, or `None` when the key holds none (absent or expired)."""
        held = _read(await self._store.get(namespace + key))
        return None if held is None else held[0]

    async def is_claimed(self, namespace: str, key: str, *, owner: str | None = None) -> bool:
        """Whether the key holds a live claim, read without claiming it.

        A claim *owner* left unknown does not count for that owner, which may resume it with
        :meth:`claim`.
        """
        held = _read(await self._store.get(namespace + key))
        if held is None:
            return False
        return not (held[0] == "unknown" and owner is not None and held[1] == owner)

    async def update(self, namespace: str, key: str, fn: Callable[[Any | None], Change[_T]]) -> _T:
        """Atomically apply *fn* to the raw record at `namespace + key`
        (:meth:`mpp.store.AtomicStore.update`), for a method that keeps records of its own."""
        return await self._store.update(namespace + key, fn)
