# Changelog

## v0.2.1

- Publish standalone Traefik plugin metadata under `github.com/ruckus-dj/ldapAuth` with a distinct display name and direct Bind test configuration.
- Document catalog installation after indexing and pinned local installation while indexing is pending. No runtime changes from v0.2.0.

## v0.2.0

First release of the ruckus-dj fork based on wiltonsr/ldapAuth v0.1.12.

- Use a synchronous single-request LDAPv3 Bind for direct LDAP/LDAPS without StartTLS or group searches. This avoids the asynchronous response dispatcher under Yaegi.
- Bound connection setup and socket operations (3 s and 5 s by default). Retry transient failures once on a fresh connection, never replay the upstream HTTP request.
- Return 401 for missing or rejected credentials, 403 for denied access and 503 for backend failure. Only 401 carries a Basic challenge.
- Isolate request usernames and middleware cookie stores. Without an explicit key, sessions now expire on middleware recreation. Configure a unique secret per trust boundary for persistent sessions.
- Change the module path to `github.com/ruckus-dj/ldapAuth`. Search, group and StartTLS configurations retain the go-ldap dispatcher.
