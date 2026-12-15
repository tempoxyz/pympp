---
pympp: patch
---

Fixed a bug where a retry's newly issued Challenge — whose offer no longer lets the Zone pay (no Zone named, or push refused) — could proceed to pay on Tempo without first settling an outstanding sent Zone withdrawal that may have already made the same payment. Added `_reconcile_zone_withdrawals` to resolve such withdrawals before any Tempo payment is attempted.
