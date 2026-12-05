#!/bin/sh
# Ordinary SMB use: browse, read and write files, RPC administration queries.
sleep 6
U='LAB/alice%Lab-Placeholder-1'
case "$MODE" in
benign-smb2)
  smbclient -L //victim -U "$U" -m SMB3
  smbclient //victim/shared -U "$U" -m SMB3 -c 'ls; cd reports; get q3.txt /tmp/q3.txt; put /etc/hostname notes.txt; ls'
  rpcclient victim -U "$U" -c 'srvinfo; netshareenumall; lsaquery; enumdomusers; getusername'
  net rpc service list -S victim -U "$U" || true
  net rpc share list -S victim -U "$U" || true ;;
benign-smb1)
  smbclient //victim/shared -U "$U" -m NT1 --option='client min protocol=NT1' -c 'ls; cd reports; get q3.txt /tmp/q3.txt; put /etc/hostname notes1.txt; ls'
  rpcclient victim -U "$U" --option='client min protocol=NT1' --option='client max protocol=NT1' -c 'srvinfo; netshareenumall' ;;
*) echo "unknown mode $MODE"; exit 2 ;;
esac
echo done $MODE
