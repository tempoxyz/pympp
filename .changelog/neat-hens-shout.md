---
pympp: major
---

Required an explicit store for `tempo.session`, removing the in-memory fallback and raising if no store is provided (consistent with `tempo.charge` and `stripe.charge`). Fixed a Stripe charge bug where a record with a non-string `stripeAccount` would stay pending rather than potentially routing to the wrong account, and fixed a race where an expired deadline before a reservation write would incorrectly reserve a slot.
