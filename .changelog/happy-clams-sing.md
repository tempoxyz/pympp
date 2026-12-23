---
pympp: patch
---

Fixed a bug where Tempo charges in non-TIP-20 currencies could be accepted by the client. Added a `_is_payable_currency` check that rejects any charge whose currency is not a TIP-20 token address (unless the amount is zero), matching the Tempo charge spec requirement.
