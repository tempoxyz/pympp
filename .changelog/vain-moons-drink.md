---
pympp: patch
---

Added a `close_settled` option to `supervise_closes`, which answers a payer's close request on a channel with nothing left to collect, so the payer gets its deposit back without waiting to withdraw.
