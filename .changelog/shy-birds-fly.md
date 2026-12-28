---
pympp: minor
---

Renamed the client class `Mpp` to `PaymentClient` in `mpp.client` and `mpp.client.transport`, keeping `Mpp` as a deprecated alias that emits a `DeprecationWarning`. Extended `mpp.server.pay` to handle FastAPI endpoints directly (without needing `mpp.server.fastapi.pay`), and deprecated `mpp.server.fastapi.pay` in favour of the unified decorator.
