---
pympp: patch
---

Fixed session credential source validation to check the credential source against the channel payer on `topUp` and `close` operations, rejecting sources that do not match the payer address or chain ID.
