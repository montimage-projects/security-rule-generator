set -e
sleep 3; for i in $(seq 30); do [ -f /shared/ready ] && break; sleep 1; done
case "$1" in attack) P=2200;; benign) P=22;; *) echo "unknown mode $1"; exit 2;; esac
cp /shared/id /tmp/id; chmod 600 /tmp/id
for i in 1 2; do ssh -i /tmp/id -p $P -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes user@victim 'id; uname -a; ls -la /etc | head -5'; sleep 1; done
