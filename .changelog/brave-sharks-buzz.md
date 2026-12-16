---
pympp: patch
---

Added `Challenge.is_same_payment()` to check whether two Challenges request the same payment, ignoring per-issuance fields such as `id`, `expires`, nonce metadata and Tempo session snapshots.
