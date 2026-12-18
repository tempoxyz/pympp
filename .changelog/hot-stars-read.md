---
pympp: patch
---

Added `settlement.success` and `settlement.failed` server events, which report a session's settlements and closes on every `Mpp` the session method is configured on. Deprecated the `on_session_settlement` and `on_session_settlement_failure` callbacks of `tempo.session()` in favor of these events.
