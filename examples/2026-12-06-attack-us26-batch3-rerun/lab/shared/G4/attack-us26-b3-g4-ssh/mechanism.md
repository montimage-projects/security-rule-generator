# Mechanism — ssh

Who is who: 198.51.100.130 = lab server (victim: OpenSSH/Dropbear, vsftpd or the Metasploit FTP reimplementation, tftpd-hpa, snmpd, BIND 9, HTTP 80/8080 or netcat 8080); 198.51.100.140 = client/attacker (generator).

SSH sessions for five SSH-carried techniques (scp of a stego JPG, interactive lateral SSH, an added device running an SSH server, firewall changes over SSH twice), plus normal SSH/scp use.

```mermaid
sequenceDiagram
  participant G as generator 198.51.100.140
  participant V as victim 198.51.100.130
  G->>V: SSH-2 over TCP 22 (encrypted after KEX) requests (mode-specific, see below)
  V-->>G: real server replies
```

Method: OpenSSH 9.6p1 client/server with sshpass (throwaway password), steghide 0.5.1 embeds a fake secret in a JPEG before scp; Dropbear 2022.83 stands in for the added device; iptables changes run over ssh (exec, then an interactive PTY). Covenant/PowerShell parts of T1001.002 are not reproduced (only the SSH/scp leg is in the capture).

## ssh-session.pcap

interactive PTY session (id, hostname, uname, ls) as labuser.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: ssh-session
  V-->>G: replies
```

## scp-stego-jpg.pcap

scp of IMG_2041.jpg carrying a steghide-embedded fake secret.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: scp-stego-jpg
  V-->>G: replies
```

## ssh-iptables-1.pcap

ssh exec as labadmin: iptables -P FORWARD/OUTPUT ACCEPT, OUTPUT accept, nat MASQUERADE, iptables-save.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: ssh-iptables-1
  V-->>G: replies
```

## ssh-iptables-2.pcap

interactive PTY as labadmin: iptables -L, FORWARD accept for the /27, OUTPUT accept 443/4444, iptables-save.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: ssh-iptables-2
  V-->>G: replies
```

## ssh-hw-addition.pcap

ssh exec to the added device (Dropbear server banner).

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: ssh-hw-addition
  V-->>G: replies
```

## ssh-benign.pcap

interactive admin session (uptime, df, ls, cat).

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: ssh-benign
  V-->>G: replies
```

## scp-benign.pcap

scp of an ordinary JPEG (IMG_2040.jpg) without hidden data.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: scp-benign
  V-->>G: replies
```

## References

- T1001.002: https://attack.mitre.org/techniques/T1001/002/
- T1001: https://attack.mitre.org/techniques/T1001/
- T1021.004: https://attack.mitre.org/techniques/T1021/004/
- T1021: https://attack.mitre.org/techniques/T1021/
- T1200: https://attack.mitre.org/techniques/T1200/
- T1599.001: https://attack.mitre.org/techniques/T1599/001/
- T1599: https://attack.mitre.org/techniques/T1599/
- Metasploit Framework 6.4.0 (commit b461f08ba3814614508938451552cffc33ac3c68): https://github.com/rapid7/metasploit-framework/tree/6.4.0
