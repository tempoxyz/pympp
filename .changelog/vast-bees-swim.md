---
pympp: patch
---

Fixed parsing of `WWW-Authenticate` headers to reject challenges that violate the auth-param grammar. Added validation to disallow tab characters as the separator between the Payment scheme and its auth-params, and to reject control characters (other than HTAB) inside quoted-string values, including escaped ones.
