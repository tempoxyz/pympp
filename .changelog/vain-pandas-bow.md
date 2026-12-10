---
pympp: minor
---

Added `spending_fee` method to `TempoMethod` and optional `spending_fee` field to `ClientMethod`, allowing payment methods to quote fees paid on top of a challenge's amount (such as Zone withdrawal fees). The client's spending options (`max_payment` and `authorize`) now count this fee alongside the amount, and a withdrawal whose fee rises above the quoted value is refused before being sent.
