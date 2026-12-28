---
pympp: major
---

Changed the default behavior of `allowed_origins=None` from paying any origin to paying no origin (raising a `PaymentError`), making origin authorization opt-in. Added an `ANY_ORIGIN` constant (`"*"`) to explicitly opt into paying any trusted origin, and added `allowed_origins` support to `SessionManager` and `session_manager`.
