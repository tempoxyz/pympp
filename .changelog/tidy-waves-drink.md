---
pympp: minor
---

Added `MppError` base class with a stable `code` property, and `errors.find()`/`errors.code()` helpers to traverse error cause chains. All existing error classes (`PaymentError`, `PaymentLimitExceededError`, `SpendingLimitExceededError`, `SignerConfigChangedError`, `ConfigurableVouchersUnsupportedError`) now inherit from `MppError` and expose machine-readable codes; `to_problem_details()` now includes a `code` field, and `VerificationFailedError`/`VerificationError` now store a `reason` attribute.
