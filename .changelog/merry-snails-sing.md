---
pympp: patch
---

Fixed the client's default transport and internal HTTP clients ignoring `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` and failing on `NO_PROXY` entries or proxy URLs httpx can't use; addresses in a `NO_PROXY` range such as `fd7a:115c:a1e0::/48` or `100.64.0.0/10` go direct; loopback hosts always go direct, and `trust_env=False` turns proxies off. A `PaymentTransport` or `SiwxTransport` built without `inner` stays direct unless given `trust_env=True`, so an enclosing client's `trust_env=False` is kept. Added the reason each offered challenge was rejected to `NoMethodFoundError`, and changed `InsufficientBalanceError` to show amounts in token units.
