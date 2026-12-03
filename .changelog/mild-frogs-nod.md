---
pympp: patch
---

Fixed a 403 identity rejection incorrectly claiming "No payment was settled." when the request carried a Payment credential, matching mppx's behavior. Added `credential` parameter to `IdentityRejectedError` and exported `ACCESS_DENIED_TYPE` from the public API.
