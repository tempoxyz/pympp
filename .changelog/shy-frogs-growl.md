---
pympp: minor
---

Added an optional `stage` field to `ServerPaymentFailedPayload` that names the verification step (e.g. `sendRawTransaction`, `preflightSponsorship`, `tryClaim`) that raised a payment failure. Introduced the internal `_payment_stage` module to tag errors with their originating step and propagate it through the `payment.failed` event.
