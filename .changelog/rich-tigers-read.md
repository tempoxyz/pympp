---
pympp: patch
---

Fixed `settle="after-handler"` routes returning an unawaited coroutine instead of a 402 when settlement failed after the handler ran.
