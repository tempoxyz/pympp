---
pympp: patch
---

Improved packaging and CI robustness: pinned dependency version floors were relaxed to minimums (`==` → `>=`) for `propcache`, `urllib3`, `yarl`, and `mcp` extras, `stripe` was split into `stripe` (alias) and `stripe-card`, `fastapi` was added as a named extra, and `server`/`dev` extras were updated with compatibility notes. Added helpful `ImportError` messages for missing optional Tempo dependencies, a wheel verification script, and tests covering install hints and the README quickstart.
