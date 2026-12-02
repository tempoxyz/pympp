---
pympp: patch
---

Fixed the server to reject HTTP requests carrying more than one Payment credential with a 400 Bad Request response, without issuing a challenge. Added internal helpers to count Payment credentials across `Authorization` and `Payment-Authorization` headers, correctly handling quoted strings and comma-separated credential lists.
