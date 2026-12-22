---
pympp: patch
---

Extracted duplicate `_now_ms` helper functions into a shared `mpp._time` module. Removed local `_now_ms` definitions from `_schedule.py`, `_store.py`, `_verification.py`, `sponsor_budget.py`, `store.py`, and `stores/sql.py` in favour of the centralised implementations.
