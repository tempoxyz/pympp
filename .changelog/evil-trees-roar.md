---
pympp: minor
---

Added `settlement_fee_tokens` function to determine appropriate fee tokens for settling or closing MACH channels, using stablecoins instead of the MACH token itself (which cannot pay fees). Added `min_balance` parameter to `resolve_fee_token` and `candidate_fee_tokens` parameter to `maybe_settle_scheduled`, and introduced `_own_fee_token` logic so payees paying their own fees select a funded stablecoin within a timeout.
