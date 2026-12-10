---
pympp: patch
---

Fixed session closes that paid out less than the recorded spend to report "unrecovered" instead of "closed", and settled charges made while a close was settling. Changed `tempo.session()` to raise `TypeError` at construction when its store lacks `compare_and_set`, since session charges and credits need atomic updates.
