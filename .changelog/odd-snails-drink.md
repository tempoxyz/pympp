---
pympp: minor
---

Removed the APIs mppx removed in 0.24.0: the `ServerMethod` `verify` hook (`broadcast` is now required), per-method `on_payment_success`, the session settlement callbacks, the client and server `on_*` shortcuts (use `on(name, handler)`), `currency` on server `tempo.charge()`, `zone_credential_grace(_ms)` and `rebuild_challenge_on_failure`. Passing a removed option now raises a `TypeError`, and the README lists the replacement for each.
