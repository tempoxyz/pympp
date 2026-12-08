---
pympp: patch
---

Fixed the server reading a Payment credential from inside another scheme's quoted parameters: commas in quoted strings no longer split the field, so the server reads the same Payment credential it counts.
