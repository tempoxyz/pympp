---
pympp: patch
---

Defaulted the Stripe Base rail's x402 facilitator to `https://x402.org/facilitator` in test mode. Made live mode raise a `ValueError` unless a `facilitator` or a custom `settle` is passed.
