#!/bin/sh
# The victim user's SMB client is made to authenticate to the attacker's SMB server (T1187); credentials are lab placeholders.
sleep 6
case "$MODE" in
attack-smb2) smbclient //victim/SHARE -U 'LAB/alice%Lab-Placeholder-1' -m SMB3 -c 'ls' ; smbclient //victim/SHARE -U 'LAB/alice%Lab-Placeholder-1' -m SMB2 -c 'ls' ;;
attack-smb1) smbclient //victim/SHARE -U 'LAB/alice%Lab-Placeholder-1' -m NT1 --option='client min protocol=NT1' -c 'ls' ;;
*) echo "unknown mode $MODE"; exit 2 ;;
esac
echo done $MODE
