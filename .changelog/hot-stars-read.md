---
pympp: minor
---

Added `settlement.success` and `settlement.failed` event names to `PaymentEventName`, along with `ServerSettlementSuccessPayload` and `ServerSettlementFailedPayload` TypedDicts. Introduced a `MethodEvents` mechanism to forward server method events (such as session settlements) to every `Mpp` instance the method is configured on; the existing `on_session_settlement` and `on_session_settlement_failure` callbacks are now deprecated in favour of these events.
