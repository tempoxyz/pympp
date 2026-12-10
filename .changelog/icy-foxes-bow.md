---
pympp: patch
---

Fixed a retried Zone payment whose new Challenge changed terms (such as the amount) for the same recipient and route sending a second withdrawal while an earlier one was unresolved. It now raises `ZoneSettlementPendingError` until the earlier withdrawal's outcome is known, or for at most the redemption grace once that withdrawal's Challenge can no longer be redeemed.
