---
pympp: minor
---

Added `DEFAULT_KEY_AUTHORIZATION_MAX_GAS` constant and a `has_key_authorization` keyword argument to `get_policy`, allowing transactions with an inline key authorization to use a higher default gas cap (8,000,000). Also introduced the `PolicyResolver` protocol to replace `Callable[[int], Policy]` in the internal fee-payer API.
