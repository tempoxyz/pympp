---
pympp: patch
---

Added a `payment_required` hook to identity provers, which answers a 402 to an unpaid request with proof, such as a sign-in-with-x signature, before the client pays. Added `mpp.x402.siwx.prover()`, an identity prover that signs sign-in-with-x challenges through this hook.
