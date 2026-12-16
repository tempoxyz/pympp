---
pympp: minor
---

Added `currencies` optional parameter to `SessionManager` and `session_manager()` to allowlist TIP-20 currency addresses the manager pays sessions in. Added `select_session_challenge` and `in_currency` helpers so management credential retries select a fresh challenge in the channel's currency, ensuring servers offering one session challenge per currency are paid correctly.
