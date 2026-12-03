---
pympp: patch
---

Added secret key rotation: `Mpp` and `verify_or_challenge` accept `secret_key=[current, *previous]`, issuing Challenges with the first key and verifying them with any.
