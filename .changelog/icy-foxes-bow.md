---
pympp: patch
---

Fixed Zone retries with changed terms (amount, metadata, digest) to the same recipient from incorrectly sending a new withdrawal while an earlier one to that recipient remains unresolved. Added `_other_terms_zone_withdrawal` to hold back such retries and raise `ZoneSettlementPendingError` until the outcome of the earlier withdrawal is known.
