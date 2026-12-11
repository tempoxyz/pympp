---
pympp: patch
---

Kept checking unresolved Zone withdrawals on retries after the Challenge expired, even when the amount changed. Only a confirmed late settlement could age out after the grace period.
