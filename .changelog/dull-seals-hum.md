---
pympp: patch
---

Added `max_payment` and `authorize` spending options to `PaymentTransport` and `Mpp`, which check any payment method's charge before a credential is created and raise `PaymentLimitExceededError` when they refuse it.
