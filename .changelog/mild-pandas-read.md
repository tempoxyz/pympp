---
pympp: patch
---

Added `x402_extensions` to `charge()` and `ChargeIntent` for declaring x402 extensions (such as Bazaar discovery) in `PAYMENT-REQUIRED` responses. Forwarded the client's payment payload extensions and resource (without query string and fragment) to the facilitator on verify and settle.
