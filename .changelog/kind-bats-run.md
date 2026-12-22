---
pympp: patch
---

Fixed `PaymentTransport` paying a later offer when `max_payment` or `authorize` refuses the selected one: the request now fails with `PaymentLimitExceededError`, as mppx does.
