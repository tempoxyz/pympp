---
pympp: minor
---

Breaking: aligned the store interface with mppx's `Store` module, so `Store.put` takes an optional `ttl_ms` (custom stores must accept `put(key, value, *, ttl_ms=None)`) and the built-in stores keep values put with it in mppx's expiring record, which pympp and mppx both read. Added mppx's `AtomicStore` protocol (`update` with `Change`, `UpdateConflictError`) and `try_claim`/`release_claim` replay claims.
