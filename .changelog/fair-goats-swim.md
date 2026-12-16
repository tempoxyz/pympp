---
pympp: patch
---

Added `MppError` with a stable `code`, plus `errors.find` and `errors.code` to read it through a cause chain. `PaymentError` is now an `MppError`, and `to_problem_details()` includes its `code`.
