---
pympp: patch
---

Fixed `challenges_payment_required_header` to raise a `TypeError` when composed x402 offers with mixed `digest` settings (body-binding vs. non-body-binding) cannot share a single `PAYMENT-REQUIRED` header. Same-terms offers that differ only in route binding are now silently dropped without adding an error to the header.
