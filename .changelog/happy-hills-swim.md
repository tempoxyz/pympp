---
pympp: patch
---

Fixed replayed Stripe PaymentIntents being reported inconsistently — `CredentialReplayedError` is now raised for any replayed PaymentIntent regardless of its status, not only when the status was `"succeeded"`.
