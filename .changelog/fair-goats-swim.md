---
pympp: minor
---

Added `MppError` base class with a stable `code` property, and `errors.find`/`errors.code` helpers for traversing exception cause chains. `PaymentError` now inherits from `MppError` and `to_problem_details()` includes a `"code"` field in its output.
