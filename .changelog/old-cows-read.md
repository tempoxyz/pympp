---
pympp: minor
---

Exported `accept_payment.negotiate` as a new public API on `mpp.server`, allowing servers to apply `Accept-Payment` header negotiation to Challenges they build themselves (outside of composed routes). Added the `mpp.server.accept_payment` module with full documentation and tests.
