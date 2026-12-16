---
pympp: minor
---

Breaking: `Store.put` now takes an optional `ttl_ms`, so custom stores must accept `put(key, value, *, ttl_ms=None)`, and the built-in stores keep values put with it in mppx's expiring record. Added mppx's `AtomicStore` protocol (`update` with `Change`, `UpdateConflictError`) and `try_claim`/`release_claim` replay claims, and deprecated `put_until` in favor of `put(..., ttl_ms=...)`.
