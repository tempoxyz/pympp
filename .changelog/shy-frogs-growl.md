---
pympp: patch
---

Added an optional `stage` field to `ServerPaymentFailedPayload` that names the verification step that raised a payment failure, such as `sendRawTransaction`, `preflightSponsorship` or `tryClaim`.
