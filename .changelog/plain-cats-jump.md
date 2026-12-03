---
pympp: patch
---

Sponsored (`feePayer`) Tempo charges are now paid only by pull: servers offer push on them only when they accept Zones, reject `hash` credentials for them and offer no fee payer on push-only routes, clients refuse to push them, and a charge request names at most ten splits. After upgrading, a server refuses `hash` credentials for sponsored challenges an earlier release issued, so let sponsored push payments in flight finish before deploying.
