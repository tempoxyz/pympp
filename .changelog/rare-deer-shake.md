---
pympp: minor
---

Added server-side negotiation of the `Accept-Payment` request header for composed routes. Offers are now ordered by the client's q-values and those given `q=0` are dropped, matching the behaviour of mppx's `AcceptPayment.rank`; a missing or unparseable header leaves the offer order unchanged.
