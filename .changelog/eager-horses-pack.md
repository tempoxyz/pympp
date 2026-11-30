---
pympp: patch
---

Fixed hash credential verification to reject challenges that set a server memo, since a shared memo cannot bind a pushed transfer to the claiming client. Aligned push payment matching with the charge spec by requiring the primary transfer to carry the challenge's attribution memo and skipping transfers bound to other challenges, with memo hashing optimised to compute once per verification rather than per transfer.
