---
pympp: patch
---

Defaulted the Stripe Base rail's x402 facilitator to `https://x402.org/facilitator` in test mode. Live mode now raises a `ValueError` unless you pass a `facilitator` or a custom `settle`.
