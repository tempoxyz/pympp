---
pympp: major
---

Removed previously deprecated APIs across the client and server: `on_challenge_received`, `on_credential_created`, `on_payment_failed`, `on_payment_response` on the client; `on_challenge_created`, `on_payment_failed`, `on_payment_success` on the server `Mpp`; `on_payment_success`, `currency`, `zone_credential_grace_ms`/`zone_credential_grace`, `on_session_settlement`, `on_session_settlement_failure`, and `rebuild_challenge_on_failure` parameters from server methods; and the `verify`/`VerifyFn` hook on `ServerMethod` (replaced by the now-required `broadcast`/`BroadcastFn`). Passing any removed option now raises a `TypeError`.
