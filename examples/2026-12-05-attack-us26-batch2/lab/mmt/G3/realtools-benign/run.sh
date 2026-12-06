#!/bin/bash
# Real-tool benign capture for G3 rules: Samba (SMB2/3 + DCERPC srvsvc/samr/lsarpc/svcctl), OpenLDAP, vsftpd, HTTP.
# Two containers (server, client) on a private network; tcpdump runs inside the server container.
set -euo pipefail
cd "$(dirname "$0")"
L=attack-us26-b2=mmt-G3
docker build -q --label $L -t attack-us26-b2/mmt-g3-bsrv:1 -f Dockerfile.server . >/dev/null
docker build -q --label $L -t attack-us26-b2/mmt-g3-bcli:1 -f Dockerfile.client . >/dev/null
docker network create --label $L --subnet 172.31.99.0/24 mmt-g3-benign >/dev/null 2>&1 || true
mkdir -p out; chmod 777 out
docker rm -f mmt-g3-bsrv mmt-g3-bcli >/dev/null 2>&1 || true
docker run -d --label $L --name mmt-g3-bsrv --hostname fs1 --network mmt-g3-benign --ip 172.31.99.10 --cap-add NET_RAW --cap-add NET_ADMIN -v $PWD/out:/out attack-us26-b2/mmt-g3-bsrv:1 >/dev/null
sleep 8
docker run --rm --label $L --name mmt-g3-bcli --network mmt-g3-benign --ip 172.31.99.20 attack-us26-b2/mmt-g3-bcli:1 bash -c '
set -x
S=172.31.99.10
smbclient -L //$S -U alice%Passw0rd! -m SMB3
smbclient //$S/share -U alice%Passw0rd! -m SMB3 -c "put /etc/hostname notes.txt; get notes.txt /tmp/n; ls; mkdir tools; put /etc/os-release tools/setup.exe; ls tools/*"
smbclient //$S/share -U alice%Passw0rd! -m NT1 -c "ls" || true
rpcclient -U alice%Passw0rd! $S -c "srvinfo;netshareenumall;netsessenum;netfileenum;enumdomusers;lsaquery;getdompwinfo"
net rpc service list -S $S -U alice%Passw0rd! || true
net rpc service status smbd -S $S -U alice%Passw0rd! || true
smbclient //$S/share -U wrong%wrong -m SMB3 -c ls || true
ldapsearch -x -H ldap://$S -b "" -s base namingContexts
ldapsearch -x -H ldap://$S -b "dc=nodomain" "(objectClass=*)" dn
ldapsearch -x -H ldap://$S -b "dc=nodomain" "(objectClass=organizationalUnit)" ou
python3 - <<EOF
import ftplib
f=ftplib.FTP("$S"); f.login("alice","Passw0rd!"); f.sendcmd("SITE HELP") if False else None
try: f.sendcmd("SITE CHMOD 644 x")
except Exception as e: print(e)
f.nlst(); f.quit()
f=ftplib.FTP("$S")
try: f.login("alice","bad:)")
except Exception as e: print(e)
EOF
wget -q -O /dev/null http://$S:8000/index.html; wget -q -O /dev/null http://$S:8000/pkg.tar.gz; curl -s -o /dev/null http://$S:8000/setup.exe
for i in 1 2 3; do curl -s -o /dev/null -d "username=alice&password=Passw0rd!" http://$S:8000/login; sleep 0.3; done
sleep 1' > out/client.log 2>&1 || true
sleep 2
docker exec mmt-g3-bsrv pkill tcpdump || true
sleep 2
docker rm -f mmt-g3-bsrv >/dev/null
docker network rm mmt-g3-benign >/dev/null
ls -la out
