---
pympp: minor
---

Added `Challenge.is_same_payment()` method to compare whether two challenges request the same payment, ignoring per-issuance fields like `id`, `expires`, nonce metadata, and Tempo session snapshots.
