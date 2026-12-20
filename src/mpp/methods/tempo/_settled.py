"""Receipts of settled Tempo charges, kept so a Credential sent again recovers them once.

After a charge settles through a route for a request whose payment may be recovered (see
``mpp.server._payment_replay``), its Receipt is kept in the charge store until the Challenge's
expiry plus the Zone redemption grace (the longest grace any server grants). The same
Credential sent again for the same request (such as after a lost response) gets that Receipt
once without settling again (mppx). A record is deleted when that replay uses it or when it is
read after it expired.

Using the one replay must be atomic, so records are kept only in an
:class:`~mpp.store.AtomicStore`, as every built-in store is; each is written with ``put``
and a ``ttl_ms`` (mppx), so a record that is never read again does not stay stored. A
``MemoryStore`` with ``max_entries`` keeps none: its slots are left to replay protection.
"""

from __future__ import annotations

import hashlib
import json
import math
import time
from dataclasses import replace
from datetime import datetime
from typing import TYPE_CHECKING, Any, cast

from mpp import Credential, Receipt
from mpp.store import AtomicStore, Change, MemoryStore, Store

if TYPE_CHECKING:
    from mpp.server.http import Request

SETTLED_KEY_PREFIX = "mppx:charge:settled:"
_TYPE = "mppx:settled"


def _store_key(credential: Credential) -> str:
    """One key per Challenge, payload and source, so one transaction paying several Challenges
    keeps a record for each."""
    material = json.dumps(
        [credential.challenge.id, credential.payload, credential.source],
        separators=(",", ":"),
        sort_keys=True,
    )
    return SETTLED_KEY_PREFIX + hashlib.sha256(material.encode()).hexdigest()


def _request_digest(request: Request) -> str:
    """Digest of a request's method and URL; the Challenge binds its body digest, if any."""
    return hashlib.sha256(f"{request.method.upper()} {request.url}".encode()).hexdigest()


def _expires_at(expires: str | None) -> float | None:
    from mpp.methods.tempo._zone import REDEMPTION_GRACE

    if not expires:
        return None
    try:
        expires_dt = datetime.fromisoformat(expires.replace("Z", "+00:00"))
    except ValueError:
        return None
    if expires_dt.tzinfo is None:
        return None
    return expires_dt.timestamp() + REDEMPTION_GRACE


def _keeps_records(store: Store | None) -> bool:
    """Whether ``store`` can use a record's one replay atomically and expire it on its own.

    A capped ``MemoryStore`` refuses new keys at capacity, so a record there would take a
    slot a later payment's replay protection needs.
    """
    if isinstance(store, MemoryStore) and store._max_entries is not None:  # pyright: ignore[reportPrivateUsage]
        return False
    return isinstance(store, AtomicStore)


async def save(
    store: Store | None, request: Request, credential: Credential, receipt: Receipt
) -> None:
    """Keep ``receipt`` of a settled payment for one replay. A failed write never fails it.

    The record also keeps the server-side ``payer``, which the ``Payment-Receipt`` header
    does not carry, so a recovered Receipt still names it.
    """
    if not _keeps_records(store):
        return
    assert store is not None
    expires_at = _expires_at(credential.challenge.expires)
    if expires_at is None or expires_at <= time.time():
        return
    try:
        value = json.dumps(
            {
                "challengeId": credential.challenge.id,
                "expires": expires_at,
                "payer": receipt.payer,
                "receipt": receipt.to_payment_receipt(),
                "request": _request_digest(request),
                "type": _TYPE,
            }
        )
        # The record keeps its own expiry too, which every reader checks.
        await store.put(_store_key(credential), value, ttl_ms=(expires_at - time.time()) * 1000)
    except Exception:  # noqa: BLE001 - the payment has settled
        return


def _record(value: Any) -> dict[str, Any] | None:
    if isinstance(value, bytes):
        value = value.decode()
    if not isinstance(value, str):
        return None
    try:
        record: object = json.loads(value)
    except ValueError:
        return None
    if not isinstance(record, dict):
        return None
    fields = cast("dict[str, Any]", record)
    expires = fields.get("expires")
    if (
        fields.get("type") != _TYPE
        or isinstance(expires, bool)
        or not isinstance(expires, (int, float))
        or not math.isfinite(expires)
    ):
        return None
    return fields


async def take(
    store: Store | None, request: Request, credential: Credential, *, take: bool
) -> Receipt | None:
    """The Receipt ``credential`` settled for this request, if kept; ``take`` uses its replay.

    A record read after it expired is deleted. Another Challenge or request recovers nothing
    and leaves the record in place.
    """
    if not _keeps_records(store):
        return None
    assert isinstance(store, AtomicStore)
    request_digest = _request_digest(request)

    missing: tuple[str, str | None] | None = None

    # The result is the kept Receipt and payer, or None.
    def use(current: Any | None) -> Change[tuple[str, str | None] | None]:
        record = _record(current)
        if record is None:
            return Change.noop(missing)
        if record["expires"] <= time.time():
            return Change.delete(missing)
        receipt = record.get("receipt")
        if (
            record.get("challengeId") != credential.challenge.id
            or record.get("request") != request_digest
            or not isinstance(receipt, str)
        ):
            return Change.noop(missing)
        payer = record.get("payer")
        found = (receipt, payer if isinstance(payer, str) else None)
        return Change.delete(found) if take else Change.noop(found)

    found = await store.update(_store_key(credential), use)
    if found is None:
        return None
    receipt, payer = found
    return replace(Receipt.from_payment_receipt(receipt), payer=payer)
