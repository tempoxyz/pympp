---
pympp: patch
---

Fixed the Stripe charge method to treat `metadata` as a per-route default rather than a fixed field, enabling correct binding verification between issued challenges and route-level metadata. Added tests covering credential rejection for mismatched `network_id` or `metadata`, composed offers differing only by metadata, and key-reordered metadata acceptance.
