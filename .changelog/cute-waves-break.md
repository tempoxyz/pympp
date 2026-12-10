---
pympp: patch
---

Fixed session client to verify signed vouchers before trusting server-reported amounts: `required_cumulative` and `spent` are no longer used to inflate recovered authorization beyond the signed voucher, and a server-reported higher deposit is only adopted after confirming it on-chain. Extracted `verify_snapshot_voucher` as a standalone helper and added `resolve_confirmed_deposit` to support the corrected planning logic.
