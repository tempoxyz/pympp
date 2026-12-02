---
pympp: minor
---

Added `compute_byte_sequence()` to emit body digests in RFC 9530 byte-sequence form (`sha-256=:<base64>:`), and updated challenge issuance to use this format. Added a new `digest=True` route option to `charge()` that automatically binds each issued Challenge to the incoming request body, mirroring mppx's `digest` route option.
