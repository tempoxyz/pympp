---
pympp: minor
---

Added `x402_offers_network` to `ChargeIntent`, which checks the facilitator's `GET /supported` endpoint before offering x402 payments to ensure the facilitator supports the charge's network. Routes with a custom `settle` hook, no facilitator, or SIWX skip the check, and failed or timed-out checks default to offering rather than withholding.
