---
pympp: patch
---

Fixed the Stripe charge method to raise `CredentialReplayedError` for a replayed PaymentIntent of any status, not only `succeeded`. Previously a replayed PaymentIntent in another status, such as `requires_action` or `requires_payment_method`, did not report the replay.
