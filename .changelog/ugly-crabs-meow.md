---
pympp: patch
---

Stripe charge failures now raise `StripeChargeError`, whose `code` says why the charge failed and whose `outcome` says whether money may have moved. Added `MppError` with a stable `code`, plus `errors.find` and `errors.code`, and `to_problem_details()` now includes the `code`.
