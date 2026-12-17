---
pympp: patch
---

Added `livemode` to the Stripe client and server `charge()` functions, so Challenges say which Stripe mode they are for. Made a client configured for one mode skip a Challenge for the other mode, so it pays another offer or raises a `NoMethodFoundError` that names the mismatch.
