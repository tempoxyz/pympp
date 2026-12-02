---
pympp: patch
---

Fixed the server to reject HTTP requests carrying more than one Payment credential with a 400 Bad Request response, without issuing a challenge. Commas inside another scheme's quoted parameters no longer split the field, so the server reads the same Payment credential it counts.
