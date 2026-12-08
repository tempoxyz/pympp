---
pympp: patch
---

Zone withdrawals are no longer sent when Tempo's latest block can't be read, and a missing Zone receipt no longer counts as proof the transaction never landed. Once a withdrawal's Challenge can no longer be redeemed, a send still waiting on the Zone is waited on only briefly before its receipt is read by hash, a late settlement found after its caller stopped waiting is kept for the next caller from its origin, and a withdrawal whose outcome stays unknown blocks its terms for at most 300 seconds more before they pay again.
