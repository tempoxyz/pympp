---
pympp: patch
---

Fixed 403 identity rejection responses to return an `application/problem+json` access-denied Problem Details body (RFC 9457) instead of plain text, aligning with mppx behavior.
