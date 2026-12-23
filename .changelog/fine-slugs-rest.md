---
pympp: patch
---

Fixed session Credentials with a `cumulativeAmount` or `additionalDeposit` above uint96 failing with an unrelated error: they are now refused as verification failures.
