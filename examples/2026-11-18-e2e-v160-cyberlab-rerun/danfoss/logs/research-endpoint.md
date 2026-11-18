## 4. Endpoint identity (integration documentation)

Sources used (vendor integration documentation only; no advisories, exploits, PoCs, honeypots or decoys were consulted):

- [A] Danfoss, "SC/SM XML Interface" (AU342138209420en-000501, 2024.04): https://assets.danfoss.com/documents/latest/376199/AU342138209420en-000501.pdf
- [B] Danfoss Operating Guide, "AK-SM8xxA 3.3 and higher – Use Header Authentication" (AQ456722659855en-000201, 2023.10): https://assets.danfoss.com/documents/latest/353954/AQ456722659855en-000201.pdf (linked from the Danfoss System Manager FAQ: https://danfoss.com/en/service-and-support/fix-and-troubleshooting/cooling-installer-hub/electronic-controllers-services-faqs/system-manager-faq)

I found no third-party integrator documentation (Niagara/Tridium, Home Assistant, openHAB, GitHub client library) that states the endpoint details. All findings below come from Danfoss's own documents.

### 1. HTTP method
**POST.**
- [A], "Command Overview" (p.18): "Both requests and responses are coded in XML. HTTP is the protocol. Requests are made via the POST command."
- [A], header-auth example (p.10-11): "POST http://10.38.25.31/xml.cgi HTTP/1.1"

### 2. URL path
**`/html/xml.cgi`** in the normative Command Overview. The document's own header-auth example uses **`/xml.cgi`** instead. A detection signature should therefore match both paths.
- [A] (p.18): "Both request parameters and the responses are carried in the body of the HTTP packet which are sent to and received from URL http://999.999.999.999/html/xml.cgi where 999.999.999.999 is the System Manager's ip address"
- [A] (p.10): "POST http://10.38.25.31/xml.cgi HTTP/1.1"

### 3. Content-Type
**No single required value is documented.** [A] shows two different values in its examples:
- Header-auth example (p.11): "Content-Type: text/xml". The same example also carries "Accept: text/xml".
- Session-control (Postman) examples (p.13-14): "Content-Type: text/plain"
- [A] describes the header only generically (p.11): "Content-Type The Media type of the body of the request (used with POST and PUT requests)." It also says: "Required items are in bold." The bold formatting did not survive text extraction, so I cannot tell whether Content-Type is marked as required.

### 4. Request envelope
The root element is **`<cmd>`**. The **`action`** attribute names the command. Responses use **`<resp action="..." error="int">`**.
- [A] (p.18): "Commands have the format: <cmd action="command" … possibly other attributes> … possibly other elements … </cmd>" and "Responses have the format: <resp action="command" …echo command attributes if any…error="int">"
- Example read-only command, [A] §1.4 read_units (p.32): "Read list of System Manager unit numbers and IP addresses. Command <cmd action="read_units"/>"
- Other documented read commands include `read_date_time` ([A] §1.10: `<cmd action="read_date_time/>`, missing closing quote as printed), `read_val`, `read_device`, `read_meter` and `read_generic_alarms`.

### 5. Credentials / session
The answer depends on the model and firmware generation. Credentials can appear as attributes on `<cmd>` in the body, or in an HTTP header named **`AKSM-Auth`**:
- **Body attributes (AK-SM 800A, legacy / "Backward Compatible", header auth disabled):** [A] (p.10): "If "Use Header Authentication" is not enabled in the comm settings, all requests should contain a valid username and password in the user= and pass= attributes of a request." Some command synopses spell the password attribute `password=`, for example [A] §1.5: `<cmd action="write_unit" auth="string" acct="string" user="string" password="string">`. So the body attribute is documented as either `pass=` or `password=`.
- **AK-SC 255:** [A]: "All request should contain a valid auth code and account code in the auth= and acct= attributes of a request." and "Write commands will function only with a valid username and password".
- **AK-SC 355:** [A]: "All requests should contain a valid username and password in the user= and pass= attributes of a request."
- **HTTP header, Basic (AK-SM 8xxA 3.3+, "Use Header Authentication" enabled):** [A] (p.10): "If "Use Header Authentication" is enabled, then the user authentication is stored in the HTTP header "AKSM-Auth" in the following format according to internet standard (RFC 7617 )". Example: "AKSM-Auth: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==". [B]: "On any header an authentication key called – aksm-auth – is needed, as soon the feature is enabled." and "Without doing it correct or the header is missing, the response will look like this: Content-Length: 12 Unauthorized".
- **Session token (AK-SM 800A 4.0+, Session Control "Permissive"/"Strict"):** first a login command carries credentials in the body. [A] (p.13): `<cmd action="getauth" user="bob" password="123" />`. The response returns `<session_token>…</session_token>`. Later requests carry the token in a header. [A] (p.14): "From now on all requests need to have this token in the header and Username and password have to be removed from the body of request: AKSM-auth: d9035c68…". In Strict mode, [A] (p.13): "XML requests cannot contain usernames and passwords, but must provide the session token in the AKSM-auth header". In Permissive mode: "If the session token is provided in the AKSM-auth header, usernames and passwords are ignored". [B] adds: "This new token must be used in the header of all coming requests … On any header an authentication key called – aksm-auth – is needed now with the new token." If the session has expired, the response is `<resp error="100"> No existing session for user/token.</resp>`.
- The header name is capitalised inconsistently across the documents ("AKSM-Auth", "AKSM-auth", "aksm-auth"). HTTP header names are case-insensitive, so match it case-insensitively.
