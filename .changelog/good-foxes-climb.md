---
pympp: patch
---

Fixed `CredentialReplayedError` to be raised for all replayed PaymentIntent statuses, not only `"succeeded"`. Previously, a replayed response with any other status (e.g. `requires_action`, `requires_payment_method`) would not correctly signal a replayed credential.
