---
pympp: minor
---

Extended sponsorship limits to cover session opens and zero-capture closes in addition to top-ups, and added a requirement that sponsored opens must accompany a content request. Added `reserve_sponsorship` as a generalized public API (preserving `reserve_top_up` as a backward-compatible wrapper) and introduced the optional `before_sponsor_exposure` parameter to `broadcast_open_transaction`.
