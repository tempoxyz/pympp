---
pympp: patch
---

Fixed duplicate Zone withdrawals when retrying an unresolved payment after its challenge expires. A withdrawal that settled too late to be redeemed is now reported once, with `ZoneSettlementPendingError.redeemable` set to `False`, so it can be reconciled instead of paid again.
