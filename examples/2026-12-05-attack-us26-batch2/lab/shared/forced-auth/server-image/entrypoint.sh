#!/bin/bash
set -e
MODE="${MODE:-fixed-challenge}"
echo "[entrypoint] forced-auth server for mode $MODE"
# wan-* modes: the coerced client sends from the RFC 1918 alias 10.20.0.32 (added in the client), while
# this server keeps its fake-WAN TEST-NET address 192.0.2.10, so the session is private -> outside.
# The benign wan mode adds the internal file-server alias 10.20.0.20 instead (private -> private).
case "$MODE" in
  wan-*)
    ip route add 10.20.0.32/32 dev eth0
    [ "$MODE" = wan-benign ] && ip addr add 10.20.0.20/32 dev eth0
    ip -4 addr show dev eth0 | sed 's/^/[entrypoint] /'; ip -4 route | sed 's/^/[entrypoint] route /' ;;
esac
case "$MODE" in
  fixed-challenge|wan-fixed-challenge)            exec /opt/venv/bin/python3 /lab/smbcap.py --challenge fixed  --smb2 on ;;
  fixed-challenge-smb1|wan-fixed-challenge-smb1)  exec /opt/venv/bin/python3 /lab/smbcap.py --challenge fixed  --smb2 off ;;
  random-challenge|wan-random-challenge)          exec /opt/venv/bin/python3 /lab/smbcap.py --challenge random --smb2 on ;;
  wan-stock-challenge)  # the stock impacket 0.12.0 CLI, no challenge option: SimpleSMBServer's default
                        exec /opt/venv/bin/python3 /opt/venv/bin/smbserver.py -smb2support PUBLIC /srv/public ;;
  benign|wan-benign)    exec smbd --foreground --no-process-group --debuglevel=1 ;;
  *) echo "unknown MODE $MODE"; exit 2 ;;
esac
