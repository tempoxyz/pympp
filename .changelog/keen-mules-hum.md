---
pympp: patch
---

Added recovery of a paid Tempo charge whose response was lost: sending the same `Credential` again for the same request returns the original `Receipt` once without settling again.
