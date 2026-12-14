---
pympp: minor
---

Added a new `mpp.server.fastapi` module with a `payment` dependency factory for FastAPI endpoints that return JSON data. Refactored the `@pay` decorator to support optional `credential`, `receipt`, and `identity` parameters and to correctly forward other framework arguments to the endpoint.
