---
pympp: patch
---

Added the `DEFAULT_KEY_AUTHORIZATION_MAX_GAS` constant and a `has_key_authorization` keyword argument to `get_policy`, so transactions with an inline key authorization get a higher default gas cap (8,000,000).
