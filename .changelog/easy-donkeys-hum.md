---
pympp: patch
---

Added mppx's store interface: an `AtomicStore` protocol with `update` and `Change`, `put(..., ttl_ms=...)` on every built-in store, `UpdateConflictError`, and `try_claim`/`release_claim` replay claim helpers. Existing store methods keep working and their docs now point to the new API.
