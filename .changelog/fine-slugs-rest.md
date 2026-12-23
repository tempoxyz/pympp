---
pympp: patch
---

Fixed out-of-range session amounts being classified as verification failures by validating `cumulativeAmount` and `additionalDeposit` fields against uint96 bounds during session credential payload parsing.
