---
pympp: patch
---

Added `x402_extensions` to `charge()` and `ChargeIntent` for declaring x402 extensions (such as Bazaar discovery) in `PAYMENT-REQUIRED` responses. Forwarded the client's payment payload extensions (other than the SIGN-IN-WITH-X proof and route binding) and resource (without query string and fragment) to the facilitator on verify and settle.
