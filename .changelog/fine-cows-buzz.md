---
pympp: patch
---

Fixed short closes (where settled amount is less than recorded spend) to report "unrecovered" instead of "closed". Added atomic store enforcement for session charges and credits to prevent silent data corruption from concurrent writes. Settlement now follows up with any charges made due during a close's settlement lease, and no-op channel updates no longer write to the backing store.
