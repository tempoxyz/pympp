---
pympp: patch
---

Added an `on_record_error` hook to the Stripe machine payments methods and `record_crypto_payment`, called with the error and a `RecordErrorPayment` when a settled stablecoin payment could not be recorded as a Stripe PaymentIntent. The payment carries the amount, transaction hash, metadata and idempotency key needed to record it again later, such as from a queue.
