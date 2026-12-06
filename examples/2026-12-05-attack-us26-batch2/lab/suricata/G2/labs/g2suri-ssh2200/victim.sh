set -e
mkdir -p /run/sshd; ssh-keygen -A >/dev/null
id user >/dev/null 2>&1 || useradd -m -s /bin/bash user
rm -f /shared/*; ssh-keygen -q -t ed25519 -N '' -f /shared/id
mkdir -p /home/user/.ssh; cp /shared/id.pub /home/user/.ssh/authorized_keys; chown -R user /home/user/.ssh; chmod 600 /home/user/.ssh/authorized_keys; chmod 644 /shared/id /shared/id.pub
case "$1" in attack) P=2200;; benign) P=22;; *) echo "unknown mode $1"; exit 2;; esac
touch /shared/ready
exec /usr/sbin/sshd -D -e -p $P
