---
pympp: patch
---

Added a `digest=True` route option to `charge()` that binds each issued Challenge to the incoming request body, mirroring mppx's `digest` route option. Zone clients now resume a withdrawal whether a server's digest is colonless or in the RFC 9530 byte-sequence form.
