---
pympp: patch
---

Added a `prepare_broadcast` callback parameter to `ChargeIntent` and the `charge()` server function, allowing an async hook to receive the final serialized transaction bytes before broadcast, such as to persist a broadcast fence. Fixed reverted transaction receipts to raise `VerificationError` instead of `InternalPaymentError`, since a reverted transaction is a final non-retryable outcome.
