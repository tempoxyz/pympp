---
pympp: patch
---

Fixed the client's default transport and internal HTTP clients ignoring `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` and failing on `NO_PROXY` entries or proxy URLs httpx can't use; loopback hosts always go direct, and `trust_env=False` turns proxies off. Added the reason each offered challenge was rejected to `NoMethodFoundError`, and changed `InsufficientBalanceError` to show amounts in token units.
