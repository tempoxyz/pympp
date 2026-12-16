---
pympp: patch
---

Added `OfferUnavailableError`. Stripe stablecoin charges under 0.01 on single-method routes now raise it instead of taking a payment Stripe can't record; composed routes drop only the unavailable offer and serve the others.
