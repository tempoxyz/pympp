---
pympp: minor
---

Added a new `MultipleCredentialsError` public exception class and exposed it via `mpp` and `mpp.server` package namespaces. The server now returns a 400 Bad Request response when a request carries more than one Payment credential across `Authorization` and `Payment-Authorization` headers or within a comma-joined field.
