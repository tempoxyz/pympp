"""Rolling limits for sponsored session transactions, shared across server instances."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, cast

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from mpp.errors import VerificationFailedError
from mpp.methods.tempo.fee_payer_policy import DEFAULT_POLICY
from mpp.store import AtomicStore, Change, UpdateConflictError

__all__ = ["SessionSponsorshipLimit"]


@dataclass(frozen=True, slots=True, kw_only=True)
class SessionSponsorshipLimit:
    """Bound session fee sponsorship over a rolling window.

    Reservations consume the maximum permitted envelope fee for the entire window,
    including failed or uncertain attempts. This conservatively bounds fees without
    trusting client-supplied fee estimates or releasing capacity after each success.
    A transaction with a key authorization reserves its larger fee budget, so fewer of
    them fit under the default ``max_total_fee``.
    Share the store and policy across every instance using the same sponsor.
    """

    per_payer: int = 5
    """Maximum sponsored session transactions per payer across all its channels in the window."""
    max_total_fee: int = DEFAULT_POLICY.max_total_fee * 100
    """Aggregate maximum permitted fees across all payers, in attodollars."""
    max_transactions: int = 100
    """Aggregate sponsored attempts; also bounds the retained rolling-window history."""
    window_seconds: int = 86_400
    """Rolling window duration, default 24 hours."""
    store: AtomicStore | None = None
    """Shared atomic backend; defaults to the session channel store."""

    def __post_init__(self) -> None:
        for name in ("per_payer", "max_total_fee", "max_transactions", "window_seconds"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if self.store is not None and not isinstance(self.store, AtomicStore):
            raise TypeError("sponsorship limit store must be an AtomicStore (with update)")


class _Entry(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    at: float = Field(ge=0, allow_inf_nan=False)
    payer: str
    fee: int = Field(ge=0)
    transaction_id: str | None = None


class _Usage(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    entries: list[_Entry]


DEFAULT_OPEN_MAX_TRANSACTIONS = 1_000
LIFECYCLE_SPONSORSHIP_SCOPE = "lifecycle"


class SponsorshipExhaustedError(VerificationFailedError):
    """Raised when a rolling per-payer or aggregate sponsorship allowance is exhausted."""

    _refresh_challenge: bool = True

    def retry_request(self, request: dict[str, Any]) -> dict[str, Any]:
        """The request a fresh Challenge offers: without ``feePayer``, so the client can
        retry self-paid, as mppx's ``limitFeePayer`` drops the fee payer once over limit."""
        details = request.get("methodDetails")
        if not isinstance(details, dict) or "feePayer" not in details:
            return request
        offered = dict(cast("dict[str, Any]", details))
        del offered["feePayer"]
        return {**request, "methodDetails": offered}


def default_open_sponsorship_limit() -> SessionSponsorshipLimit:
    """Default rolling allowance for sponsored opens and zero-capture closes."""
    return SessionSponsorshipLimit(
        per_payer=5,
        max_total_fee=DEFAULT_POLICY.max_total_fee * DEFAULT_OPEN_MAX_TRANSACTIONS,
        max_transactions=DEFAULT_OPEN_MAX_TRANSACTIONS,
        window_seconds=86_400,
    )


async def reserve_sponsorship(
    *,
    limit: SessionSponsorshipLimit,
    store: AtomicStore,
    chain_id: int,
    sponsor: str,
    payer: str,
    maximum_fee: int,
    transaction_id: str,
    exhausted_message: str = "Session sponsorship allowance exhausted",
    scope: str | None = None,
) -> None:
    """Atomically consume a payer allowance and aggregate fee allowance before broadcast."""
    prefix = f"mpp:session:sponsorship:{scope}" if scope else "mpp:session:sponsorship"
    key = f"{prefix}:{chain_id}:{sponsor.lower()}"
    payer = payer.lower()
    transaction_id = transaction_id.lower()
    if maximum_fee < 0:
        raise VerificationFailedError("Invalid sponsorship fee limit")

    def change(raw: Any | None) -> Change[None]:
        now = time.time()
        try:
            usage = _Usage.model_validate_json(raw) if raw is not None else _Usage(entries=[])
        except (ValidationError, TypeError, ValueError) as error:
            raise VerificationFailedError("Invalid stored sponsorship usage") from error
        entries = [entry for entry in usage.entries if entry.at > now - limit.window_seconds]
        if any(
            entry.transaction_id == transaction_id and entry.payer == payer for entry in entries
        ):
            return Change.noop()
        if (
            sum(entry.payer == payer for entry in entries) >= limit.per_payer
            or len(entries) >= limit.max_transactions
            or sum(entry.fee for entry in entries) + maximum_fee > limit.max_total_fee
        ):
            raise SponsorshipExhaustedError(exhausted_message)
        entries.append(_Entry(at=now, payer=payer, fee=maximum_fee, transaction_id=transaction_id))
        return Change.set(json.dumps(_Usage(entries=entries).model_dump(), separators=(",", ":")))

    try:
        await store.update(key, change)
    except UpdateConflictError as error:
        raise VerificationFailedError(
            "Sponsorship reservation contention exceeded retry limit"
        ) from error


async def reserve_top_up(
    *,
    limit: SessionSponsorshipLimit,
    store: AtomicStore,
    chain_id: int,
    sponsor: str,
    payer: str,
    maximum_fee: int,
    transaction_id: str,
) -> None:
    """Atomically consume a payer allowance and aggregate fee allowance before a top-up."""
    await reserve_sponsorship(
        limit=limit,
        store=store,
        chain_id=chain_id,
        sponsor=sponsor,
        payer=payer,
        maximum_fee=maximum_fee,
        transaction_id=transaction_id,
        exhausted_message="Session top-up sponsorship allowance exhausted",
    )
