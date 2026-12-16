---
pympp: patch
---

Fixed Stripe idempotency conflicts to be treated as invalid Challenges (raising `CredentialReplayedError`) rather than unknown outcomes, covering additional error signals including HTTP 409, `idempotency_key_in_use` codes, and the `idempotent-replayed` response header.
