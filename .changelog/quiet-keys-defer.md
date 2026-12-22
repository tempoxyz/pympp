---
pympp: patch
---

Changed an access key's charge to leave the fee token to the chain, as mppx does, instead of picking one from the key's spending limits. Pass `payer_fee_token` to set one the key can spend.
