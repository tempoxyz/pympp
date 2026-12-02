---
pympp: patch
---

Fixed expired and invalid challenges raising errors instead of silently returning their 402 responses to the caller. A `PaymentExpiredError` or `InvalidChallengeError` is now raised when the initial unpaid request receives an expired or invalid challenge, consistent with mppx behavior.
