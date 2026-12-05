---
pympp: patch
---

Changed the Tempo client to pay a charge's 32-byte `methodDetails.memo` on the primary transfer in place of the attribution memo and to send memo-less splits as plain transfers, as mppx clients do. Servers accept such payments without the attribution memo only for fee-sponsored charges without a body digest, as the mppx server does, and refuse to issue a server-memo charge that is unsponsored, bound to a request body or whose memo is not 32 bytes of hex.
