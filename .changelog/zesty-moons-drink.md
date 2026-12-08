---
pympp: patch
---

Fixed test assertions in the charge recovery and replay test suites to correctly reflect the nonce-required behavior introduced in mppx#1273, where a challenge without a nonce now rejects hash credentials immediately (returning `REPLAYED`) without running the route.
