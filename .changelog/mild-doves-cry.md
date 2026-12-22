---
pympp: patch
---

Fixed payment scheme regex patterns to avoid nested possessive quantifiers (`*+`) that were mishandled by CPython 3.11.0–3.11.4, replacing them with atomic groups (`(?>…)`) for compatibility. Added tests covering the affected credential extraction cases.
