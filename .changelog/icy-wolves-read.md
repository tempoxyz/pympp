---
pympp: patch
---

Fixed `NoMethodFoundError` to sanitize server-supplied values in error messages by replacing non-printable and non-ASCII characters with `?` and truncating long strings, preventing control characters from appearing in error output.
