---
pympp: minor
---

Added support for paying Stripe charge challenges with a held Shared Payment Token (SPT) via a new `spt` parameter on `stripe.charge()` and `StripeMethod`. Introduced `SptTerms` and `SptFn` types for SPT callbacks, and made `create_token`/`payment_method` optional when `spt` is provided.
