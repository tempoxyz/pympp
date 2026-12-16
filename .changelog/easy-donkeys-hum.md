---
pympp: minor
---

Added `AtomicStore` protocol with `update` (atomic read-modify-write via compare-and-swap), `Change` dataclass, `UpdateConflictError`, and `try_claim`/`release_claim` helpers, aligning the store interface with mppx's `Store` module. Extended `put` on all built-in stores (`MemoryStore`, `RedisStore`, `SQLiteStore`, `SQLStore`) with an optional `ttl_ms` keyword argument, and deprecated `ExpiringStore`, `ExpiringPutStore`, `CompareAndSetStore`, and `put_if_absent` in favour of the new atomic primitives.
