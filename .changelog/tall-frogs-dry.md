---
pympp: patch
---

Fixed challenge parsing to match mppx: `parse_www_authenticate` finds the `Payment` challenge in a multi-scheme `WWW-Authenticate` value, accepts an empty `realm`, and rejects non-string echo fields instead of coercing them.
