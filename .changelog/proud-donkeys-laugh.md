---
pympp: patch
---

Fixed `CredentialReplayedError` to respond with 402 `invalid-challenge` and a fresh challenge instead of 403 `verification-failed` with no challenge, aligning with mppx behavior and draft-httpauth-payment replay protection. Clients treat a 402 after a signed authorization as final and will not pay again, preventing double payment.
