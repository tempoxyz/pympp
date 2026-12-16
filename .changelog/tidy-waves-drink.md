---
pympp: patch
---

Added `MppError` with a stable `code`, plus `errors.find` and `errors.code`, and gave the SDK's errors machine-readable codes, which `to_problem_details()` now includes. Added `reason` to `VerificationFailedError` so callers can stop parsing error messages.
