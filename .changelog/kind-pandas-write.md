---
pympp: patch
---

Fixed a bug where a transfer already counted by a hash payment would incorrectly return `invalid-challenge` instead of `verification-failed` when retrying a broadcast transaction. Added `_disown_replay` and `_transaction_replay_error` methods to properly distinguish between owned claims (transaction attempts) and unowned claims (hash payments already counted).
