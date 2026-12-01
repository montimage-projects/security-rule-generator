# Research for CVE-2021-44228 (Log4Shell)

## CVE Information
**CVE-2021-44228**: Apache Log4j2 JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints.

**Source**: https://www.cve.org/CVERecord?id=CVE-2021-44228

**Description**: Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2, 2.12.3, and 2.3.1) JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints. An attacker who can control log messages or log message parameters can execute arbitrary code loaded from LDAP servers when message lookup substitution is enabled.

**Weakness**: CWE-20, CWE-400, CWE-502

## ATT&CK Technique
**T1190** - Exploit Public-Facing Application
**Source**: https://attack.mitre.org/techniques/T1190/

## References
- **CVE-2021-44228**: https://www.cve.org/CVERecord?id=CVE-2021-44228 (confirmed)
- **ATT&CK T1190**: https://attack.mitre.org/techniques/T1190/ (confirmed)

## Network-Observable Indicators

### Primary Indicators
1. **Protocol**: HTTP/1.1 (port 80, 443, or application-specific ports)
2. **Field**: HTTP URI, User-Agent header, or other HTTP headers
3. **Pattern**: JNDI lookup string containing `${jndi:` pattern
4. **Sub-patterns**:
   - `${jndi:ldap://` - LDAP-based JNDI lookup
   - `${jndi:rmi://` - RMI-based JNDI lookup
   - `${jndi:dns://` - DNS-based JNDI lookup
   - `${jndi:corba://` - CORBA-based JNDI lookup
5. **Obfuscation variants** (to evade simple string matching):
   - `${${lower:jndi}:ldap://` - lowercase encoding
   - `${${lower:j}${lower:n}${lower:d}${lower:i}:ldap://` - character-by-character encoding
   - `${${env:VAR:-}ndi:ldap://` - environment variable substitution
   - URL-encoded variants: `${%24%7Bjndi:ldap://`
   - Mixed case: `${Jndi:LDAP://`

### Attack Flow
1. Attacker sends HTTP request with JNDI injection string in URI, header, or parameter
2. Log4j processes the log message and performs JNDI lookup
3. JNDI lookup connects to attacker-controlled LDAP/RMI server
4. LDAP/RMI server returns malicious Java class
5. Class is deserialized and executed on the target system

### Direction
- **Primary**: Client → Server (injection in request)
- **Secondary**: Server → Internet (outbound JNDI connection to attacker's LDAP/RMI server)

## Existing Rules

| Rule | Path | Source | Match Basis |
|------|------|--------|-------------|
| 77.log4shell_attack | rules/77.log4shell_attack.xml | mmt-security repo | Same CVE-2021-44228, same indicator (JNDI injection patterns in HTTP URI/User-Agent) |

## External Traces

| Path | Role | Size | Notes |
|------|------|------|-------|
| check/pcap/77.log4shel_ldap_uri_params_ev0_1request.pcap | Attack | Existing in repo | LDAP JNDI injection via HTTP URI |

## Evidence Plan
- **Attack pcap**: check/pcap/77.log4shel_ldap_uri_params_ev0_1request.pcap (existing)
- **Benign pcap**: check/pcap/http_1flow_p30.pcap (HTTP traffic without JNDI injection)
- **Lab generation**: cyberlab mission for JNDI injection variants if available
