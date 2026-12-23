---
pympp: patch
---

Made the `store` argument of the Stripe `create` function optional. Tempo charges still need a shared store in live mode; test mode falls back to an in-memory store.
