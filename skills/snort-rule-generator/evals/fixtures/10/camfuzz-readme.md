# CamFuzz 0.4

CamFuzz sends fuzz cases built from a template to a network service, one case at a time.

## Transports

- `--tcp` (default): opens one TCP connection per case to `--port` (default 80), writes the case and closes the connection.
- `--udp`: sends each case as one UDP datagram to `--port`. With `--udp` the port has no default and must be given. A case longer than the path MTU leaves the host as IP fragments.
- `--dry-run`: writes the cases to standard output; nothing is sent.

## Payload generators

- `--template FILE`: a request template with a `FUZZ` marker. The bundled `templates/http-cgi.tpl` is `GET /cgi-bin/FUZZ HTTP/1.0`.
- `--strings FILE`: replaces `FUZZ` with each line of FILE in turn. The bundled `strings/basic.list` holds long `A` runs, `%n%n%n%n`, `../../../../etc/passwd` and `AREALLYBADSTRING`.
- `--random N`: replaces `FUZZ` with N random bytes.
