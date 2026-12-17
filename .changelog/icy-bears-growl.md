---
pympp: minor
---

Added `sdk_identifier()` as a new public function in `mpp.methods.stripe.analytics`. Added an optional `store: CompareAndSetStore` parameter to `ChargeIntent.__init__`, `SptPayments.__init__`, and `server.charge`, enabling atomic charge tracking across instances so that a Credential with an unknown outcome can be recovered when sent again.
