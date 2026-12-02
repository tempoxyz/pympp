---
pympp: minor
---

Added a `retry_after` property to `PaymentError` and a `retry_after` parameter to `VerificationFailedError` and `VerificationError` constructors to support specifying how long clients should wait before retrying. The server now sends a `Retry-After` HTTP header on 402/403 responses when the error has this value set.
