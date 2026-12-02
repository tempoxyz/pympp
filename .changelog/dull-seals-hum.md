---
pympp: minor
---

Added `mpp.client.spend` module with `AssetLimit`, `Authorize`, `Context`, `Plan`, and `Requirement` types for client-side spending controls independent of payment method. Added `max_payment` and `authorize` parameters to `PaymentTransport` and `Mpp`, and introduced `PaymentLimitExceededError` to signal when a payment is refused before a credential is created.
