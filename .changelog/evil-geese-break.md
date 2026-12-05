---
pympp: patch
---

Changed the Stripe charge method to treat `metadata` as a per-route default rather than a fixed field, so each route can set its own Stripe `metadata`.
