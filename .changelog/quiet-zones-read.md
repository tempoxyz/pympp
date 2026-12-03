---
pympp: patch
---

Added an optional `prepare_selection` hook to `ClientMethod`, which payment clients await before selecting a challenge. A Tempo charge client pinned to a custom `rpc_url` now reads its chain there first, so it skips a Zone offer that settles on another chain for one it can pay.
