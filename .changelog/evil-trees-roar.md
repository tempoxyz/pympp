---
pympp: patch
---

Fixed session settles and closes of MACH channels, which now pay fees in a fee stablecoin instead of MACH, which cannot pay fees. A payee paying its own fee now names a stablecoin whose balance covers the fee, and leaves the choice to the chain when it finds none.
