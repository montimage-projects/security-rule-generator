set -e
id ftpuser >/dev/null 2>&1 || useradd -m -s /bin/bash ftpuser; echo 'ftpuser:Exf1lPass!' | chpasswd
mkdir -p /var/run/vsftpd/empty; echo 'quarterly figures' > /home/ftpuser/public.txt; chown ftpuser /home/ftpuser/public.txt
cat > /etc/vsftpd.conf <<'EOF'
listen=YES
listen_ipv6=NO
anonymous_enable=NO
local_enable=YES
write_enable=YES
local_umask=022
pasv_enable=YES
pasv_min_port=30000
pasv_max_port=30010
seccomp_sandbox=NO
secure_chroot_dir=/var/run/vsftpd/empty
pam_service_name=vsftpd
EOF
exec vsftpd /etc/vsftpd.conf
