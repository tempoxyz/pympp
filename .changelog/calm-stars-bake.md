---
pympp: minor
---

Added `ExpiringPutStore` protocol and `put_until` method to `MemoryStore`, `RedisStore`, `SQLStore`, and `SQLiteStore`, enabling writes with an absolute expiry deadline that replaces any existing value and its prior expiry.
