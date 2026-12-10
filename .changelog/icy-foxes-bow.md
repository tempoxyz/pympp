---
pympp: patch
---

Fixed a retried Zone payment whose new Challenge changed terms (such as the amount) for the same recipient and route sending a second withdrawal while an earlier one was unresolved. It now raises `ZoneSettlementPendingError` until the earlier withdrawal's outcome is known, while other routes and resources still pay on their own.
