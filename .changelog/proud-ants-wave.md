---
pympp: minor
---

Added OUSD as a supported Tempo fee token, now prioritized first in `FEE_TOKENS` and `AUTO_SWAP_CURRENCIES` for both mainnet and testnet. OUSD can now fund both swap payments and transaction fees directly, removing the previous restriction that required a separate fee token when paying or swapping in OUSD.
