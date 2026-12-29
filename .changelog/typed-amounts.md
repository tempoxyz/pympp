---
pympp: minor
---

Added `mpp.amount.Amount` and `mpp.address.Address`, which the Tempo and Stripe charge request schemas now parse wire amounts and addresses into; `max_amount` on the Tempo charge and session clients accepts an `Amount`, and `max_amount_decimals` is deprecated.
