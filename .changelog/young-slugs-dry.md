---
pympp: minor
---

Added `on_record_error` callback parameter to `record_crypto_payment`, `TempoPayments`, `BasePayments`, `MachinePayments`, and `create`, along with the new `RecordErrorPayment` dataclass and `OnRecordError` type alias. When a settled crypto payment cannot be recorded as a Stripe PaymentIntent, the hook receives the error and payment details for retry (e.g. via a queue) without raising.
