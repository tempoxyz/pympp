---
pympp: patch
---

Answered a 403 identity rejection with an `application/problem+json` Problem Details body that says access was denied and no payment was settled, as mppx does. A 403 sent after a payment already settled keeps the plain-text reason.
