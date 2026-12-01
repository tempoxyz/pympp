---
pympp: patch
---

Fixed a test assertion in the split memo strictness tests to handle potentially `None` memo values by coercing them to empty strings before sorting.
