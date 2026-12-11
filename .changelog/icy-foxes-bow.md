---
pympp: patch
---

Fixed a retried Zone payment whose new Challenge changed terms (such as the amount) for the same server, recipient and route sending a second withdrawal while an earlier one was unresolved. It now raises `ZoneSettlementPendingError` until the earlier withdrawal's outcome is known, or for at most 5 minutes once its Challenge can no longer be redeemed, while other servers, routes and resources still pay on their own. Its own terms keep failing closed until its outcome is known.

Added an optional `can_handle_request` predicate to `ClientMethod`, and a `request` argument to `PaymentRuntime.challenge_candidates` and `order_challenges`, so the Tempo method checks whether a Zone offer is payable for the server that sent it.
