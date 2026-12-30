---
pympp: patch
---

Added `on_challenge` hook support to `Client`, `PaymentTransport`, `PaymentClient`, and `McpClient`, allowing callers to programmatically decline payments before a credential is created. Added the `OnChallenge` type alias and `PaymentDeclinedError` error class to support this feature.
