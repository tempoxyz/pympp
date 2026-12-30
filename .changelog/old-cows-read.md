---
pympp: patch
---

Exported `accept_payment.negotiate` as a new public API on `mpp.server`, allowing servers to apply `Accept-Payment` header negotiation to Challenges they build themselves (outside of composed routes).
