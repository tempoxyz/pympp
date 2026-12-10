---
pympp: patch
---

Fixed the session client trusting server-reported amounts: recovering a channel from a server snapshot now relies only on a voucher signed by the channel's own signer, advanced by the larger of the request amount and the server's minimum voucher delta, instead of the snapshot's unsigned `required_cumulative` and `spent`. A higher deposit the server reports is used only after it is confirmed on chain, and only when the local deposit cannot fund the next voucher.
