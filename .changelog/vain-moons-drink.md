---
pympp: minor
---

Added `close_settled` parameter to `supervise_closes`, enabling it to close channels with a pending close request but nothing above the settled amount left to capture (using `mppx closeSettled` with no voucher required). Also refactored the internal `finalize` closure into a module-level `_finalize_at` helper.
