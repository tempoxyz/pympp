---
pympp: minor
---

Made the `store` parameter optional (defaulting to `None`) in `TempoPayments`, `BasePayments`, `MachinePayments`, and the `create()` function. In test mode without a store, Tempo charges fall back to a shared in-memory store; in live mode without a store, Tempo charges raise a descriptive error at charge time rather than at construction.
