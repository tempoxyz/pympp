---
pympp: patch
---

Added `retry_after` to `PaymentError`, `VerificationFailedError` and `VerificationError`, which servers send as a `Retry-After` header when a payment fails.
