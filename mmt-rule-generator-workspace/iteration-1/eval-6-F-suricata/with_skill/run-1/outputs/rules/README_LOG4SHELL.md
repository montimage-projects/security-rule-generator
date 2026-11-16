# Log4Shell (CVE-2021-44228) Detection Rules

## Suricata Rules: `log4shell_jndi_detection.rules`

Six rules covering the Log4Shell JNDI injection attack vector:

| SID  | Description |
|------|-------------|
| 1000001 | Canonical `${jndi:<proto>://...}` in HTTP payload |
| 1000002 | URL-encoded variant (`%24%7Bjndi%3Aldap%3A%2F%2F...`) |
| 1000003 | Obfuscated via variable interpolation (`${${lower:jndi}:...}`) |
| 1000004 | Environment variable injection (`${j${env:VAR:-}ndi:...}`) |
| 1000005 | Bare `${jndi:` partial match (lower-fidelity) |
| 1000006 | JNDI payload in HTTP headers |

### Pre-requisites
- Suricata 6.0+ with HTTP Inspect configured
- `http2` and `stream5` (or `stream10`) enabled
- `stream.reassemble` direction set to `both`

### Usage
Include in `suricata.yaml`:
```yaml
outputs:
  - unified2:
      enabled: yes
  - fast:
      enabled: yes
      filename: fast.log

rule-files:
  - log4shell_jndi_detection.rules
```

Or test inline:
```bash
suricata -r attack.pcap -c suricata.yaml -A full
```

## MMT-Security Rule: `77.log4shell_attack.xml`

Pre-existing MMT rule (ID 77) with 16 evasion signatures including:
- Double-brace interpolation: `${${::-j}${::-n}${::-d}${::-i}:...}`
- Lower/upper case mixing: `${${lower:jndi}:${lower:ldap}:...}`
- Env-var injection: `${j${env:DOESNOTEXIST:-}ndi:...}`

Compiled output: `77.log4shell_attack.so`
