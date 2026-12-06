# Mechanism: Active Directory trust discovery LDAP filters (dsquery-style) and ordinary LDAP lookups, cleartext

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

ldapsearch sends the dsquery filter "(objectClass=trustedDomain)" and two variants to a real OpenLDAP server; dsquery itself is Windows-only and binds with Kerberos sign and seal by default, so this is a cleartext stand-in client.
