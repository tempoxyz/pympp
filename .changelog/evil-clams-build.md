---
pympp: patch
---

Added `livemode` to the Stripe client and server `charge()` functions, so Challenges say which Stripe mode they are for. Made a client configured for one mode refuse a Challenge for the other mode with a `ValueError`.
