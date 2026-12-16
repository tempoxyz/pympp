---
pympp: patch
---

Fixed auth-param parsing to accept only SP and HTAB (RFC 9110 OWS) as whitespace, rejecting other Unicode whitespace characters. Extended auth-param key parsing to accept all `tchar` characters (not just alphanumerics, `_`, and `-`) and improved boundary detection between payment challenges and adjacent auth schemes.
