---
pympp: patch
---

Fixed a retried Zone payment whose new Challenge changed terms (such as the amount) for the same server, recipient and route sending a second withdrawal while an earlier one was unresolved. It now raises `ZoneSettlementPendingError` until the earlier withdrawal's outcome is known, or for at most 5 minutes once its Challenge can no longer be redeemed, while other servers, routes and resources still pay on their own. Its own terms keep failing closed until its outcome is known.
