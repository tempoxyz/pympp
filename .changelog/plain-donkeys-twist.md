---
pympp: patch
---

Fixed `try_claim` to return `False` when the Redis server's clock has already passed the claim's deadline, preventing a replay marker from being written with an immediately-expiring TTL. The Redis Lua swap script now checks the server's own clock before writing and returns a distinct code that propagates as a failed claim.
