---
pympp: patch
---

Added a `currencies` option to `SessionManager` and `session_manager()` that limits which TIP-20 currencies the manager pays sessions in. Fixed management credential retries to pick a fresh Challenge in the channel's currency, so servers that offer one session Challenge per currency are paid correctly.
