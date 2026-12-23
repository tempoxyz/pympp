---
pympp: major
---

Raised `DEFAULT_KEY_AUTHORIZATION_MAX_GAS` from 8,000,000 to 15,000,000 to cover real Tempo ID key installs (~9.7M gas on mainnet). Updated `get_policy` to scale `max_total_fee` proportionally with the raised gas default (preserving the base fee budget per unit of gas), and updated `SponsorBudget.max_in_flight_total_fee` default accordingly (now 10× the largest per-transaction fee budget the policy allows).
