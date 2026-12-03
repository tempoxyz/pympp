---
pympp: patch
---

Added an optional `prepare_selection` hook to `ClientMethod`, which payment clients await before selecting a challenge. A Tempo charge client pinned to a custom `rpc_url` now reads its chain there first, so it skips a Zone offer that settles on another chain for one it can pay. The read takes at most three seconds, and a 402 from an origin outside `allowed_origins` runs no selection hook. Selection also takes the request that received the challenges (`ClientMethod.can_handle_request`), so a Tempo client counts a Zone withdrawal already under way for a newly issued challenge only from the origin that may resume it. Runtimes and Tempo methods overriding the selection hooks with their earlier signatures keep working, and a replaced `can_handle_challenge` still applies.
