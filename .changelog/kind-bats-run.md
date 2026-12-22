---
pympp: patch
---

Fixed the client to refuse the selected offer when it exceeds `max_payment` rather than silently falling back to a later offer, matching mppx behavior. Updated tests to reflect that `PaymentLimitExceededError` is raised immediately when the first offer is over the limit instead of attempting subsequent offers.
