---
pympp: patch
---

Changed an access key's charge to leave the fee token to the chain, as mppx does, instead of picking one from the key's spending limits. Set `fee_token` on `tempo.charge()` to choose one the key can spend.
