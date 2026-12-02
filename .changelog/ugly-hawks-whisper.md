---
pympp: patch
---

Fixed the server to reject HTTP requests carrying more than one Payment credential with a 400 Bad Request response, without issuing a challenge. A single Payment credential sent next to other `Authorization` schemes is still accepted.
