---
pympp: patch
---

Zone withdrawals are no longer sent when Tempo's latest block can't be read, and a missing Zone receipt past `valid_before` counts as proof the transaction never landed only once the Zone has reached that time. A late settlement found after its caller stopped waiting is kept for the next caller from its origin.
