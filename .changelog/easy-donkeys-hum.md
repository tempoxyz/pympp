---
pympp: minor
---

Aligned the store interface with mppx's `Store` module. Breaking: `Store.put` now takes an optional `ttl_ms`, so custom stores must accept `put(key, value, *, ttl_ms=None)`. Added the `AtomicStore` protocol with `update` and `Change`, `UpdateConflictError` (mppx's message) after 32 conflicting attempts by default (`max_attempts` on `RedisStore`, `SQLiteStore` and `SQLStore`), and `try_claim`/`release_claim` replay claims, which use a store's own `try_claim`/`release_claim` when it has them (`MemoryStore`, `SQLiteStore` and `SQLStore` do). `RedisStore`, `SQLiteStore` and `SQLStore` now store values put with `ttl_ms` in mppx's expiring record, so pympp and mppx read each other's expiring values on a shared backend. A replay marker written with `put` now expires at its own deadline, and `Change.set(None)` now removes the key instead of raising.
