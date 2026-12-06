#!/bin/bash
# One branch per trace (MODE = trace name without .pcap); an unknown mode fails.
set -u
host="$1"; mode="$2"
sleep 4
VIP=$(getent hosts "$host" | awk '{print $1}')
echo "victim=$VIP mode=$mode"
cat > /tmp/pw.sh <<'EOF'
#!/bin/sh
echo labpass
EOF
chmod +x /tmp/pw.sh
export SSH_ASKPASS=/tmp/pw.sh SSH_ASKPASS_REQUIRE=force DISPLAY=:0
SSHO="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password -o PubkeyAuthentication=no"
case "$mode" in
  attack)   # T1571: interactive-style SSH session to TCP 2200
    for c in 'id; uname -a' 'ls -la /etc | head -5' 'cat /etc/os-release'; do setsid -w ssh $SSHO -p 2200 labuser@"$VIP" "$c" </dev/null || exit 1; sleep 1; done ;;
  benign)   # the same SSH sessions on the standard port 22
    for c in 'id; uname -a' 'ls -la /etc | head -5' 'cat /etc/os-release'; do setsid -w ssh $SSHO -p 22 labuser@"$VIP" "$c" </dev/null || exit 1; sleep 1; done ;;
  *) echo "Error: mode '$mode' has no branch in gen.sh" >&2; exit 2;;
esac
