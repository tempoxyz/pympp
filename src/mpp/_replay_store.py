"""Guard against instance-local replay protection.

A method that must accept a Credential once needs an explicit store, since an in-memory one only
remembers the Credentials this process accepted: another instance (or this one after a restart)
would accept the same Credential again. :func:`require_explicit_store` refuses a missing store;
a caller that accepts instance-local protection passes :class:`mpp.stores.MemoryStore` on
purpose. EVM charges and x402 still fall back to an in-memory store outside production, which
:func:`check_fallback_allowed` refuses in production or on a multi-instance platform, as in mppx.
"""

from __future__ import annotations

import os
from typing import NoReturn

# Set by platforms that run several instances, or restart them freely.
_PLATFORM_VARS = (
    "AWS_LAMBDA_FUNCTION_NAME",
    "DYNO",
    "FLY_APP_NAME",
    "K_SERVICE",
    "NETLIFY",
    "RAILWAY_ENVIRONMENT",
    "RENDER",
    "VERCEL",
)
# ``NODE_ENV`` is accepted for parity with mppx.
_ENVIRONMENT_VARS = ("MPP_ENV", "NODE_ENV")


def production_runtime() -> str | None:
    """Return the variable that marks this runtime as production, or ``None``."""
    for name in _PLATFORM_VARS:
        if os.environ.get(name):
            return name
    for name in _ENVIRONMENT_VARS:
        if os.environ.get(name, "").strip().lower() == "production":
            return f"{name}=production"
    return None


def check_fallback_allowed(method: str, option: str) -> None:
    """Raise when *method* would fall back to an in-memory store in production.

    Args:
        method: The method missing a store, such as ``tempo.charge``.
        option: Where to pass one, such as ``tempo.charge(store=...) or Mpp(store=...)``.

    Raises:
        RuntimeError: If :func:`production_runtime` detects production.
    """
    reason = production_runtime()
    if reason is None:
        return
    raise RuntimeError(
        f"{method} has no store configured, and this runtime looks like production or a "
        f"multi-instance platform ({reason}), where an in-memory store lets another instance "
        f"accept a replayed Credential. Pass a shared store via {option}: "
        "mpp.stores.RedisStore (Redis or Valkey), mpp.stores.SQLStore (Postgres) or "
        "mpp.stores.SQLiteStore (one instance). To accept instance-local replay protection, "
        "pass mpp.stores.MemoryStore() explicitly."
    )


def require_explicit_store(method: str, option: str) -> NoReturn:
    """Raise because *method* has no replay store: there is no silent in-memory fallback.

    Replay protection that only lives in one process lets another instance (or this one after a
    restart) accept the same Credential again, so a store is always passed on purpose.

    Args:
        method: The method missing a store, such as `tempo.charge`.
        option: Where to pass one, such as `tempo.charge(store=...) or Mpp(store=...)`.

    Raises:
        RuntimeError: Always.
    """
    raise RuntimeError(
        f"{method} has no store configured. Replay protection needs a store: pass one via "
        f"{option}, such as mpp.stores.RedisStore (Redis or Valkey), mpp.stores.SQLStore "
        "(Postgres) or mpp.stores.SQLiteStore (one instance). For development, tests or a "
        "single instance, pass mpp.stores.MemoryStore() explicitly to accept replay "
        "protection scoped to this process."
    )
