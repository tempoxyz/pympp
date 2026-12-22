---
pympp: patch
---

Fixed `try_claim` on `RedisStore` returning `True` when Redis dropped the replay marker as soon as it was written, which happened when the Redis server's clock had already passed the claim's deadline. The claim now fails instead.
