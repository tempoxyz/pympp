---
pympp: patch
---

Enforce rolling sponsorship allowances on sponsored session opens and co-sponsored zero-capture closes (falling back to unsponsored closes when exhausted and skipping quota for same-account closes), require content requests for sponsored opens without enabling HTTP delivery accounting on `Mpp.broadcast_credential`, and gracefully degrade to self-paid opens (omitting `feePayer` in new challenges and accepting self-paid `0x76` opens) when aggregate sponsorship capacity is exhausted.
