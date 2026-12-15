---
pympp: minor
---

Added `OfferUnavailableError` to the public API. Fixed Stripe crypto charges under 0.01 on single-method routes by raising `OfferUnavailableError` at resolve time instead of silently accepting a payment that Stripe cannot record; composed routes now drop only the unavailable offer rather than failing the entire request.
