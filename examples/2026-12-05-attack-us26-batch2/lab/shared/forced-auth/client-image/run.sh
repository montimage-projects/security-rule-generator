#!/bin/bash
# One MODE = one trace. The client is the coerced victim authenticating to a rogue SMB server; the
# server NTLMSSP CHALLENGE (fixed vs random) is the detection marker. Best-effort; exits 0.
# wan-* modes: the client sends from the RFC 1918 alias 10.20.0.32 to the fake-WAN server 192.0.2.10
# (private -> outside); wan-benign goes to the internal file server alias 10.20.0.20 (private -> private).
HOST="${1:-victim}"; MODE="${2:-fixed-challenge}"
SRV=192.0.2.10
USER="LAB\\alice"; PASS="Passw0rd!Lab123"
case "$MODE" in
  wan-*)
    ip addr add 10.20.0.32/32 dev eth0
    if [ "$MODE" = wan-benign ]; then SRV=10.20.0.20; fi
    ip route replace "$SRV/32" dev eth0 src 10.20.0.32
    ip -4 addr show dev eth0 | sed 's/^/[gen] /'; ip -4 route | sed 's/^/[gen] route /' ;;
esac
echo "[gen] waiting for SMB server $SRV:445"
for i in $(seq 1 60); do timeout 2 bash -c ": </dev/tcp/$SRV/445" 2>/dev/null && { echo "[gen] server up after ${i}s"; break; }; sleep 1; done
sleep 2
run(){ echo "+ $*"; "$@" 2>&1 | sed "s/^/  /"; echo "  (rc=${PIPESTATUS[0]})"; }
case "$MODE" in
  fixed-challenge|wan-fixed-challenge)
    echo "### smbclient SMB2 -> rogue impacket smbserver (fixed challenge 1122334455667788)"
    run smbclient "//$SRV/PUBLIC" -U "$USER%$PASS" -m SMB3 -c "ls; quit" ;;
  fixed-challenge-smb1|wan-fixed-challenge-smb1)
    echo "### smbclient SMB1 (NT1) -> rogue impacket smbserver (fixed challenge)"
    run smbclient "//$SRV/PUBLIC" -U "$USER%$PASS" -m NT1 --option="client min protocol=NT1" --option="client max protocol=NT1" --option="client ipc min protocol=NT1" -c "ls; quit" ;;
  random-challenge|wan-random-challenge)
    echo "### smbclient SMB2 -> rogue capture server (random challenge, Responder/ntlmrelayx-style)"
    run smbclient "//$SRV/PUBLIC" -U "$USER%$PASS" -m SMB3 -c "ls; quit" ;;
  wan-stock-challenge)
    echo "### smbclient SMB2 -> stock impacket smbserver.py -smb2support (default challenge)"
    run smbclient "//$SRV/PUBLIC" -U "$USER%$PASS" -m SMB3 -c "ls; quit" ;;
  benign|wan-benign)
    echo "### benign smbclient -> Samba file server (valid labuser, normal session + file read)"
    run smbclient "//$SRV/public" -U "LAB\\labuser%Passw0rd!Lab123" -m SMB3 -c "ls; get readme.txt /tmp/r.txt; quit" ;;
  *) echo "unknown MODE $MODE" >&2; exit 2 ;;
esac
echo "[gen] mode $MODE complete"; exit 0
