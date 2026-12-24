---
pympp: patch
---

Fixed `payment-outcome-unknown` answering a push payment to always raise `PaymentOutcomeUnknownError` with the transaction hash, regardless of whether a new Challenge is offered, including in the last round. Previously, when no Challenge was present, the 402 response was returned instead of raising.
