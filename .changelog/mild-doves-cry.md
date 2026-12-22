---
pympp: patch
---

Fixed servers on Python 3.11.0 to 3.11.4 failing to read a `Payment` credential when the `Authorization` header also carries another scheme with a quoted parameter.
