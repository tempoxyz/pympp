---
pympp: minor
---

Added `MppError` base class with a stable `code` property, `StripeChargeError` for classifying Stripe charge failures with structured outcome information, and `errors.find`/`errors.code` helpers to traverse error cause chains. Added a `code` field to `to_problem_details()` output and refined Stripe charge error handling to report specific, machine-readable codes (`stripe.card_declined`, `stripe.outcome_unknown`, etc.) instead of generic `VerificationFailedError` messages.
