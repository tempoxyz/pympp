---
pympp: patch
---

Defaulted the Base rail's x402 facilitator to `https://x402.org/facilitator` in test mode, and added a clear `ValueError` requiring an explicit facilitator in live mode. Added tests covering the new default, the live-mode requirement, and explicit facilitator/custom settle overrides.
