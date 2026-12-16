---
pympp: minor
---

Added a `payment_required` hook to `Prover` that lets identity provers answer a 402 on an unpaid request with proof (e.g. a SIWX signature) before falling back to payment. Added `mpp.x402.siwx.prover()` as a new identity prover that signs SIWX challenges via this hook, replacing the need to wrap transports with `SiwxTransport`.
