---
pympp: minor
---

Added `livemode` parameter to Stripe client and server `charge()` functions, `SptPayments`, and related schemas/models. The client now surfaces the challenge's `livemode` to `create_token` callbacks via `OnChallengeParameters` and raises a `ValueError` when configured with a specific mode that conflicts with the challenge's declared mode.
