---
pympp: patch
---

Fixed validation of challenge metadata to reject non-string keys or values, raising a `ValueError` when `meta` is not a dictionary of strings to strings.
