---
pympp: minor
---

Breaking: `tempo.session()` built without a store, directly or through `Mpp(store=...)`, now raises instead of keeping channel state in memory; pass `MemoryStore()` to keep it in one process. A stored Stripe charge record whose `stripeAccount` isn't a string now stays pending instead of being retried on the platform account, and a reservation whose deadline passed before it was written is refused.
