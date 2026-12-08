---
pympp: minor
---

Added `credential_grace` / `credential_grace_ms` parameters to `ChargeIntent` and `charge()`, extending the late-credential grace period to `hash` credentials (not just `zone`), and deprecated the narrower `zone_credential_grace` / `zone_credential_grace_ms` parameters. Fixed the push-payment client flow to raise `PaymentOutcomeUnknownError` with the transaction hash instead of silently returning a 402, so callers can reconcile an on-chain payment that the server rejected.
