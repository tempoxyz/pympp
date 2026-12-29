---
pympp: minor
---

Added `mpp.replay.ReplayLedger`, which `tempo.charge()` now uses for transaction, Zone and proof claims, keeping claims for a broadcast whose outcome is unknown. A `tempo.charge()` or `stripe.charge()` without a store, or `Mpp(store=...)`, now raises instead of falling back to memory: pass `MemoryStore()` to opt in.
