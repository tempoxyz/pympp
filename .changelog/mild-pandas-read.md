---
pympp: minor
---

Added `x402_extensions` parameter to `charge()` and `ChargeIntent` for declaring x402 extensions (such as Bazaar discovery) in `PAYMENT-REQUIRED` responses. Added forwarding of client payment payload extensions and resource (stripped of query string and fragment) to the facilitator during verify and settle.
