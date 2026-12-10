---
pympp: patch
---

Added `spending_fee` to `TempoMethod` and an optional `spending_fee` field to `ClientMethod`, so the client's `max_payment` and `authorize` options count a fee paid on top of a challenge's amount (such as a Zone withdrawal fee), and an offer the fee takes over `max_payment` is skipped for the next one. A withdrawal whose fee rose above the counted one is refused before it is sent, and resuming a withdrawal already sent counts no new fee.
